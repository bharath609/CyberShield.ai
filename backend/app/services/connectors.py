"""Live log connectors.

Five connector types are supported:

* ``entra`` — Microsoft Entra ID / Microsoft 365 sign-in logs via Graph API.
* ``aws_cloudtrail`` — AWS CloudTrail events via LookupEvents (SigV4 signed).
* ``google_workspace`` — Google Workspace login/admin/drive audit activities.
* ``sysmon_file`` — local JSON / JSONL / CSV drop folder for Windows/Sysmon.
* ``webhook`` — push endpoint for any forwarder/agent using a per-connector token.

Pull connectors fetch incrementally (using the last successful sync time) and
map vendor records into the canonical event schema. Every fetched row goes
through the same validation, ingestion, detection, and playbook pipeline as
manual uploads.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import re
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.time import to_naive_utc, utcnow
from app.models.connector import Connector
from app.schemas.enums import EventType
from app.services.auth import generate_ingest_token
from app.services.detection import run_detection
from app.services.ingestion import ingest_rows
from app.services.playbooks import evaluate_playbooks

VALID_EVENT_TYPES = {item.value for item in EventType}

CONNECTOR_TYPES: dict[str, dict[str, Any]] = {
    "entra": {
        "label": "Microsoft Entra ID / Microsoft 365",
        "mode": "pull",
        "description": "Pulls sign-in logs from Microsoft Graph using an app registration.",
        "config_fields": ["azure_tenant_id", "client_id", "client_secret"],
        "secret_fields": ["client_secret"],
    },
    "aws_cloudtrail": {
        "label": "AWS CloudTrail",
        "mode": "pull",
        "description": "Pulls management events via CloudTrail LookupEvents with SigV4 signing.",
        "config_fields": ["region", "access_key_id", "secret_access_key", "session_token"],
        "secret_fields": ["secret_access_key", "session_token"],
    },
    "google_workspace": {
        "label": "Google Workspace",
        "mode": "pull",
        "description": "Pulls Admin SDK audit activities (login, admin, drive) via OAuth.",
        "config_fields": [
            "client_id",
            "client_secret",
            "refresh_token",
            "applications",
        ],
        "secret_fields": ["client_secret", "refresh_token"],
    },
    "sysmon_file": {
        "label": "Windows / Sysmon drop folder",
        "mode": "pull",
        "description": "Reads JSON, JSONL, or CSV export files dropped into a local directory.",
        "config_fields": ["directory"],
        "secret_fields": [],
    },
    "webhook": {
        "label": "Push webhook / log forwarder",
        "mode": "push",
        "description": "Receives events pushed by any agent or automation using a one-time token.",
        "config_fields": ["source_name"],
        "secret_fields": [],
    },
}

SOURCE_PREFIX = {
    "entra": "entra",
    "aws_cloudtrail": "aws",
    "google_workspace": "google",
    "sysmon_file": "sysmon",
    "webhook": "push",
}

USERNAME_RE = re.compile(r"[^A-Za-z0-9._@-]+")
HOSTNAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


# ----------------------------------------------------------------------
# Small sanitizers
# ----------------------------------------------------------------------


def _safe_username(value: Any, default: str = "unknown-user") -> str:
    text = str(value or "").strip().replace("\\", "/")
    if "/" in text:
        text = text.rsplit("/", 1)[-1]
    text = USERNAME_RE.sub("_", text).strip("._-")
    if not text:
        text = default
    if not text[0].isalnum():
        text = f"u-{text}"
    return text[:64]


def _safe_hostname(value: Any, default: str = "unknown-host") -> str:
    text = str(value or "").strip().replace(" ", "-")
    text = HOSTNAME_RE.sub("-", text).strip(".-_")
    if not text:
        text = default
    if not text[0].isalnum():
        text = f"h-{text}"
    return text[:64]


def _safe_ip(value: Any, default: str = "0.0.0.0") -> str:
    text = str(value or "").strip()
    try:
        return str(ip_address(text))
    except ValueError:
        return default


def _safe_status(value: Any, default: str = "success") -> str:
    text = str(value or default).strip().lower()
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return (text or default)[:32]


def _safe_resource(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    # Resource names are free text in the canonical schema; drop control chars.
    return re.sub(r"[\x00-\x1f\x7f]", " ", text)[:256]


def _clean_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in metadata.items():
        if value is None or value == "":
            continue
        key_text = re.sub(r"[^A-Za-z0-9_.-]", "_", str(key))[:64]
        if not key_text:
            continue
        if isinstance(value, (dict, list)):
            continue
        text = str(value)
        # Never place credential-like keys into metadata.
        if any(fragment in key_text.lower() for fragment in ("secret", "password", "token")):
            continue
        cleaned[key_text] = text[:512]
        if len(cleaned) >= 18:
            break
    return cleaned


def _iso(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if "T" not in text and re.match(r"^\d{4}-\d{2}-\d{2}[ ]\d{2}:", text):
        text = text.replace(" ", "T", 1)
    if text.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", text):
        return text
    if re.match(r"^\d{4}-\d{2}-\d{2}T", text):
        return text + "Z"
    return None


def _deterministic_event_id(source_type: str, record: Any) -> str:
    digest = hashlib.sha1(
        json.dumps(record, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:20]
    return f"evt-{SOURCE_PREFIX.get(source_type, 'log')}-{digest}"


def _canonical(
    source_type: str,
    *,
    event_type: str,
    username: Any,
    source_ip: Any,
    hostname: Any,
    timestamp: Any,
    resource: Any = None,
    status: Any = None,
    metadata: dict[str, Any] | None = None,
    record: Any = None,
    event_id: Any = None,
) -> dict[str, Any]:
    if event_type not in VALID_EVENT_TYPES:
        event_type = "other"
    resolved_timestamp = _iso(timestamp) or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    resolved_id = str(event_id) if event_id else ""
    resolved_id = re.sub(r"[^A-Za-z0-9._:-]", "-", resolved_id)[:64]
    if not resolved_id:
        resolved_id = _deterministic_event_id(source_type, record if record is not None else {
            "timestamp": resolved_timestamp,
            "event_type": event_type,
            "username": str(username),
            "source_ip": str(source_ip),
            "hostname": str(hostname),
        })
    return {
        "event_id": resolved_id,
        "timestamp": resolved_timestamp,
        "event_type": event_type,
        "username": _safe_username(username),
        "source_ip": _safe_ip(source_ip),
        "hostname": _safe_hostname(hostname),
        "resource": _safe_resource(resource),
        "status": _safe_status(status) if status else None,
        "metadata": _clean_metadata(metadata or {}),
    }


# ----------------------------------------------------------------------
# Vendor record mapping
# ----------------------------------------------------------------------


def map_entra_record(record: dict[str, Any]) -> dict[str, Any]:
    error_code = (record.get("status") or {}).get("errorCode", 0)
    failed = bool(error_code not in (0, "0", None))
    user = record.get("userPrincipalName") or record.get("userDisplayName") or "entra-user"
    device = (record.get("deviceDetail") or {}).get("displayName")
    location = record.get("location") or {}
    return _canonical(
        "entra",
        event_type="login_failed" if failed else "login_success",
        username=user,
        source_ip=record.get("ipAddress"),
        hostname=device or "entra-id",
        timestamp=record.get("createdDateTime"),
        resource=record.get("appDisplayName") or record.get("resourceDisplayName"),
        status="failure" if failed else "success",
        metadata={
            "geo_country": location.get("countryOrRegion"),
            "geo_city": location.get("city"),
            "app": record.get("appDisplayName"),
            "client_app": record.get("clientAppUsed"),
            "conditional_access": record.get("conditionalAccessStatus"),
            "risk_level": record.get("riskLevelDuringSignIn"),
            "error_code": error_code,
        },
        record=record,
        event_id=record.get("id"),
    )


_CLOUDTRAIL_LOGIN = {"ConsoleLogin", "AssumeRole", "GetSessionToken", "GetFederationToken"}
_CLOUDTRAIL_READ = {
    "GetObject",
    "GetObjectVersion",
    "ListObjects",
    "ListObjectsV2",
    "GetSecretValue",
    "DescribeSecret",
    "GetParameter",
    "GetParameters",
    "GetParameterHistory",
    "GetFile",
}
_CLOUDTRAIL_PRIV = {
    "CreateAccessKey",
    "CreateUser",
    "CreateLoginProfile",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "PutGroupPolicy",
    "AddUserToGroup",
    "CreatePolicyVersion",
    "UpdateAssumeRolePolicy",
}


def _cloudtrail_event_type(event_name: str, event_source: str) -> str:
    lowered = event_name.lower()
    if "bedrock" in event_source.lower():
        if "invokeagent" in lowered or "invoke" in lowered and "tool" in lowered:
            return "ai_tool_call"
        if "invokemodel" in lowered or "converse" in lowered:
            return "ai_prompt"
    if event_name in _CLOUDTRAIL_LOGIN:
        return "login_success"
    if event_name in _CLOUDTRAIL_READ or event_name.startswith(("GetObject", "GetSecretValue")):
        return "file_access"
    if event_name in _CLOUDTRAIL_PRIV:
        return "privilege_change"
    return "other"


def map_cloudtrail_record(record: dict[str, Any]) -> dict[str, Any]:
    event_name = str(record.get("eventName") or "Unknown")
    event_source = str(record.get("eventSource") or "aws")
    identity = record.get("userIdentity") or {}
    error_code = record.get("errorCode")
    failed = bool(error_code)
    event_type = _cloudtrail_event_type(event_name, event_source)
    if event_type == "login_success" and failed:
        event_type = "login_failed"
    username = (
        identity.get("userName")
        or identity.get("arn")
        or identity.get("principalId")
        or identity.get("type")
        or "aws-actor"
    )
    params = record.get("requestParameters") or {}
    resource: Any = None
    if isinstance(params, dict):
        bucket = params.get("bucketName")
        key = params.get("key") or params.get("objectKey")
        if bucket:
            resource = f"s3://{bucket}/{key}" if key else f"s3://{bucket}"
        else:
            resource = (
                params.get("secretId")
                or params.get("name")
                or params.get("modelId")
                or params.get("roleName")
                or params.get("policyArn")
                or params.get("functionName")
            )
    return _canonical(
        "aws_cloudtrail",
        event_type=event_type,
        username=username,
        source_ip=record.get("sourceIPAddress"),
        hostname=f"aws-{record.get('awsRegion') or 'cloud'}",
        timestamp=record.get("eventTime"),
        resource=resource,
        status="failure" if failed else "success",
        metadata={
            "event_name": event_name,
            "event_source": event_source,
            "aws_region": record.get("awsRegion"),
            "account_id": record.get("recipientAccountId"),
            "identity_type": identity.get("type"),
            "user_agent": record.get("userAgent"),
        },
        record=record,
        event_id=record.get("eventID"),
    )


def _google_activity_type(application: str, names: list[str]) -> str:
    lowered = " ".join(names).lower()
    app = (application or "").lower()
    if "login" in app or "login_" in lowered or "logout" in lowered:
        if "failure" in lowered or "failed" in lowered or "challenge" in lowered:
            return "login_failed"
        return "login_success"
    if any(
        token in lowered
        for token in (
            "grant_admin_privilege",
            "create_user",
            "change_password",
            "add_group_member",
            "role_change",
            "user_privilege",
        )
    ):
        return "privilege_change"
    if "drive" in app or any(token in lowered for token in ("view", "download", "preview", "edit")):
        return "file_access"
    return "other"


def map_google_record(record: dict[str, Any]) -> dict[str, Any]:
    actor = record.get("actor") or {}
    events = record.get("events") or []
    if not isinstance(events, list) or not events:
        events = [{}]
    names = [str(event.get("name") or "") for event in events if isinstance(event, dict)]
    primary = events[0] if isinstance(events[0], dict) else {}
    params = primary.get("parameters") or []
    param_map = {
        str(item.get("name")): item.get("value")
        for item in params
        if isinstance(item, dict) and item.get("name")
    }
    application = str(record.get("applicationName") or primary.get("type") or "google")
    event_type = _google_activity_type(application, names)
    failed = event_type == "login_failed"
    resource = (
        param_map.get("doc_title")
        or param_map.get("document_name")
        or param_map.get("target_user")
        or param_map.get("user_email")
        or primary.get("name")
    )
    return _canonical(
        "google_workspace",
        event_type=event_type,
        username=actor.get("email") or actor.get("profileId") or "google-user",
        source_ip=record.get("ipAddress"),
        hostname=f"google-{application}" if application else "google-workspace",
        timestamp=(record.get("id") or {}).get("time"),
        resource=resource,
        status="failure" if failed else "success",
        metadata={
            "application": application,
            "event_name": names[0] if names else None,
            "actor_type": actor.get("callerType"),
            "user_agent": (record.get("id") or {}).get("applicationName"),
        },
        record=record,
        event_id=(record.get("id") or {}).get("uniqueQualifier"),
    )


_SYSMON_EVENT_TYPES = {
    1: "process_start",
    3: "other",
    11: "file_access",
    4624: "login_success",
    4625: "login_failed",
    4648: "login_success",
    4672: "privilege_change",
    4720: "privilege_change",
    4722: "privilege_change",
    4728: "privilege_change",
    4732: "privilege_change",
}


def map_sysmon_record(record: dict[str, Any]) -> dict[str, Any]:
    raw_type = record.get("event_type") or record.get("EventType")
    event_id_value = record.get("EventID") or record.get("event_id_code") or record.get("EventId")
    try:
        numeric_id = int(event_id_value) if event_id_value is not None else None
    except (TypeError, ValueError):
        numeric_id = None
    event_type = str(raw_type) if raw_type else _SYSMON_EVENT_TYPES.get(numeric_id or 0, "other")
    legacy_id = str(event_id_value) if event_id_value is not None else ""
    username = (
        record.get("username")
        or record.get("SubjectUserName")
        or record.get("UserName")
        or record.get("User")
        or record.get("TargetUserName")
        or "windows-user"
    )
    timestamp = (
        record.get("timestamp")
        or record.get("UtcTime")
        or record.get("TimeCreated")
        or record.get("@timestamp")
        or record.get("time")
    )
    resource = (
        record.get("resource")
        or record.get("TargetFilename")
        or record.get("TargetObject")
        or record.get("Image")
        or record.get("CommandLine")
        or record.get("ObjectName")
    )
    return _canonical(
        "sysmon_file",
        event_type=event_type,
        username=username,
        source_ip=record.get("source_ip") or record.get("IpAddress") or record.get("SourceIp"),
        hostname=record.get("hostname") or record.get("Computer") or record.get("host"),
        timestamp=timestamp,
        resource=resource,
        status=(
            record.get("status")
            or ("failure" if event_type == "login_failed" else "success")
        ),
        metadata={
            "windows_event_id": legacy_id,
            "channel": record.get("Channel") or "Microsoft-Windows-Sysmon",
            "process": record.get("Image"),
            "parent_process": record.get("ParentImage"),
        },
        record=record,
        event_id=record.get("RecordID") and f"sysmon-{record.get('RecordID')}",
    )


MAPPERS = {
    "entra": map_entra_record,
    "aws_cloudtrail": map_cloudtrail_record,
    "google_workspace": map_google_record,
    "sysmon_file": map_sysmon_record,
}


def map_records(source_type: str, payload: Any) -> list[dict[str, Any]]:
    """Convert vendor payloads into canonical raw rows for ingestion."""
    if isinstance(payload, dict) and isinstance(payload.get("events"), list):
        payload = payload["events"]
    records = payload if isinstance(payload, list) else [payload]
    records = [record for record in records if isinstance(record, dict)]
    if source_type == "webhook":
        return records
    mapper = MAPPERS.get(source_type)
    if mapper is None:
        return records
    return [mapper(record) for record in records]


# ----------------------------------------------------------------------
# Pullers
# ----------------------------------------------------------------------


def _since(connector: Connector, hours: int = 24) -> datetime:
    last = connector.last_sync_at
    if last is None:
        last = to_naive_utc(utcnow()) - timedelta(hours=hours)
    return last


def _fetch_entra(connector: Connector, settings: Settings) -> list[dict[str, Any]]:
    config = connector.config or {}
    tenant = str(config.get("azure_tenant_id") or "").strip()
    client_id = str(config.get("client_id") or "").strip()
    client_secret = str(config.get("client_secret") or "").strip()
    if not tenant or not client_id or not client_secret:
        raise ValueError("Entra connector requires azure_tenant_id, client_id and client_secret")
    timeout = settings.connector_http_timeout_seconds
    token_response = httpx.post(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        },
        timeout=timeout,
    )
    token_response.raise_for_status()
    token = token_response.json().get("access_token")
    if not token:
        raise ValueError("Entra token response did not include an access_token")
    since = _since(connector).strftime("%Y-%m-%dT%H:%M:%SZ")
    response = httpx.get(
        "https://graph.microsoft.com/v1.0/auditLogs/signIns",
        params={
            "$top": min(settings.connector_max_events_per_sync, 500),
            "$filter": f"createdDateTime ge {since}",
        },
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )
    response.raise_for_status()
    return list(response.json().get("value") or [])


def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4_headers(
    *,
    method: str,
    url: str,
    service: str,
    region: str,
    access_key: str,
    secret_key: str,
    body: bytes,
    session_token: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return SigV4 headers for an AWS API request (deterministic helper)."""
    host = urlparse(url).netloc
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    headers = {"host": host, "x-amz-date": amz_date}
    headers.update(extra_headers or {})
    if session_token:
        headers["x-amz-security-token"] = session_token
    sorted_names = sorted(headers)
    canonical_headers = "".join(
        f"{name}:{' '.join(str(headers[name]).strip().split())}\n" for name in sorted_names
    )
    signed_headers = ";".join(sorted_names)
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    canonical_uri = urlparse(url).path or "/"
    canonical_request = "\n".join(
        [method.upper(), canonical_uri, "", canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return headers


def _fetch_cloudtrail(connector: Connector, settings: Settings) -> list[dict[str, Any]]:
    config = connector.config or {}
    region = str(config.get("region") or "us-east-1")
    access_key = str(config.get("access_key_id") or "").strip()
    secret_key = str(config.get("secret_access_key") or "").strip()
    if not access_key or not secret_key:
        raise ValueError("CloudTrail connector requires access_key_id and secret_access_key")
    url = f"https://cloudtrail.{region}.amazonaws.com/"
    body = json.dumps(
        {
            "MaxResults": min(settings.connector_max_events_per_sync, 50),
            "StartTime": int(_since(connector).replace(tzinfo=timezone.utc).timestamp()),
        }
    ).encode("utf-8")
    headers = sigv4_headers(
        method="POST",
        url=url,
        service="cloudtrail",
        region=region,
        access_key=access_key,
        secret_key=secret_key,
        body=body,
        session_token=str(config.get("session_token") or "") or None,
        extra_headers={
            "content-type": "application/x-amz-json-1.1",
            "x-amz-target": "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents",
        },
    )
    response = httpx.post(
        url, content=body, headers=headers, timeout=settings.connector_http_timeout_seconds
    )
    response.raise_for_status()
    events: list[dict[str, Any]] = []
    for item in response.json().get("Events") or []:
        native = item.get("CloudTrailEvent")
        if isinstance(native, str):
            try:
                native = json.loads(native)
            except json.JSONDecodeError:
                continue
        if isinstance(native, dict):
            if not native.get("eventID") and item.get("EventId"):
                native["eventID"] = item["EventId"]
            if not native.get("eventTime") and item.get("EventTime"):
                native["eventTime"] = item["EventTime"]
            events.append(native)
    return events


def _fetch_google_workspace(connector: Connector, settings: Settings) -> list[dict[str, Any]]:
    config = connector.config or {}
    client_id = str(config.get("client_id") or "").strip()
    client_secret = str(config.get("client_secret") or "").strip()
    refresh_token = str(config.get("refresh_token") or "").strip()
    if not client_id or not client_secret or not refresh_token:
        raise ValueError("Google Workspace connector requires client_id, client_secret and refresh_token")
    timeout = settings.connector_http_timeout_seconds
    token_response = httpx.post(
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
        timeout=timeout,
    )
    token_response.raise_for_status()
    token = token_response.json().get("access_token")
    if not token:
        raise ValueError("Google token response did not include an access_token")
    applications = config.get("applications") or ["login"]
    if isinstance(applications, str):
        applications = [item.strip() for item in applications.split(",") if item.strip()]
    start_time = _since(connector).strftime("%Y-%m-%dT%H:%M:%SZ")
    records: list[dict[str, Any]] = []
    for application in applications:
        response = httpx.get(
            f"https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/{application}",
            params={
                "maxResults": min(settings.connector_max_events_per_sync, 1000),
                "startTime": start_time,
            },
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
        )
        response.raise_for_status()
        records.extend(response.json().get("items") or [])
    return records


def _read_sysmon_directory(
    connector: Connector, settings: Settings
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    config = connector.config or {}
    directory_value = str(config.get("directory") or "").strip()
    if not directory_value:
        raise ValueError("sysmon_file connector requires a directory")
    directory = Path(directory_value)
    if not directory.is_absolute():
        from app.core.config import APP_DIR

        directory = APP_DIR / directory
    if not directory.exists() or not directory.is_dir():
        raise ValueError(f"directory not found: {directory}")

    state = dict(connector.state or {})
    files_state = dict(state.get("files") or {})
    records: list[dict[str, Any]] = []
    limit = settings.connector_max_events_per_sync

    candidates = sorted(
        [path for path in directory.iterdir() if path.is_file() and path.suffix.lower() in {".json", ".jsonl", ".csv", ".ndjson"}],
        key=lambda path: path.name,
    )
    for path in candidates:
        if len(records) >= limit:
            break
        stat = path.stat()
        marker = {"size": stat.st_size, "mtime": stat.st_mtime}
        if files_state.get(path.name) == marker:
            continue
        text = path.read_text(encoding="utf-8-sig")
        suffix = path.suffix.lower()
        parsed: list[dict[str, Any]] = []
        if suffix == ".csv":
            parsed = [dict(row) for row in csv.DictReader(io.StringIO(text))]
        elif suffix in {".jsonl", ".ndjson"}:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    parsed.append(item)
        else:
            try:
                payload = json.loads(text) if text.strip() else []
            except json.JSONDecodeError:
                payload = []
            if isinstance(payload, dict):
                payload = payload.get("events") if isinstance(payload.get("events"), list) else [payload]
            if isinstance(payload, list):
                parsed = [item for item in payload if isinstance(item, dict)]
        records.extend(parsed[: limit - len(records)])
        files_state[path.name] = marker

    state["files"] = files_state
    return records, state


# ----------------------------------------------------------------------
# Sync runner
# ----------------------------------------------------------------------


def run_connector_sync(
    db: Session, connector: Connector, settings: Settings | None = None
) -> dict[str, Any]:
    """Fetch, normalize, ingest and detect events for one connector."""
    settings = settings or get_settings()
    source_type = connector.source_type
    new_state = dict(connector.state or {})
    result: dict[str, Any] = {
        "connector_id": connector.id,
        "source_type": source_type,
        "accepted": 0,
        "rejected": 0,
        "duplicates": 0,
        "total_rows": 0,
        "error": None,
        "status": "ok",
    }
    try:
        if source_type == "entra":
            native = _fetch_entra(connector, settings)
        elif source_type == "aws_cloudtrail":
            native = _fetch_cloudtrail(connector, settings)
        elif source_type == "google_workspace":
            native = _fetch_google_workspace(connector, settings)
        elif source_type == "sysmon_file":
            native, new_state = _read_sysmon_directory(connector, settings)
        elif source_type == "webhook":
            raise ValueError("webhook connectors are push-based; use the ingest endpoint")
        else:
            raise ValueError(f"unsupported connector type '{source_type}'")

        rows = map_records(source_type, native)
        ingestion = ingest_rows(
            db, rows, settings, tenant_id=connector.tenant_id, start_row=1
        )
        detection = run_detection(db, settings, tenant_id=connector.tenant_id)
        evaluate_playbooks(db, settings, connector.tenant_id)

        connector.state = new_state
        connector.last_sync_at = to_naive_utc(utcnow())
        connector.last_status = "ok"
        connector.last_error = None
        connector.last_event_count = ingestion.accepted
        db.add(connector)
        db.commit()

        result.update(
            {
                "accepted": ingestion.accepted,
                "rejected": ingestion.rejected,
                "duplicates": ingestion.duplicates,
                "total_rows": ingestion.total_rows,
                "events_analyzed": detection.events_analyzed,
            }
        )
    except Exception as exc:  # noqa: BLE001 - connector failures stay isolated
        db.rollback()
        connector = db.get(Connector, connector.id) or connector
        connector.last_sync_at = to_naive_utc(utcnow())
        connector.last_status = "error"
        connector.last_error = str(exc)[:500]
        connector.last_event_count = 0
        db.add(connector)
        db.commit()
        result["status"] = "error"
        result["error"] = str(exc)[:500]
    return result


def find_connector_by_token(db: Session, token: str) -> Connector | None:
    from app.services.auth import hash_api_key

    return db.execute(
        select(Connector).where(Connector.token_hash == hash_api_key(token))
    ).scalar_one_or_none()


def issue_connector_token(connector: Connector) -> str:
    """Assign a fresh push token to a connector and return it once."""
    token, prefix, token_hash = generate_ingest_token()
    connector.token_prefix = prefix
    connector.token_hash = token_hash
    return token


def mask_connector_config(connector: Connector) -> dict[str, Any]:
    from app.services.notifications import mask_config

    return mask_config(connector.config)


def merge_connector_config(
    source_type: str, new_config: dict[str, Any], existing: dict[str, Any] | None
) -> dict[str, Any]:
    from app.services.notifications import merge_masked_config

    merged = merge_masked_config(new_config or {}, existing)
    fields = CONNECTOR_TYPES.get(source_type, {}).get("config_fields")
    if fields:
        merged = {key: value for key, value in merged.items() if key in fields}
    return merged


def connector_payload(db: Session, connector: Connector) -> dict[str, Any]:
    return {
        "id": connector.id,
        "name": connector.name,
        "source_type": connector.source_type,
        "config": mask_connector_config(connector),
        "enabled": connector.enabled,
        "sync_interval_seconds": connector.sync_interval_seconds,
        "token_prefix": connector.token_prefix,
        "last_sync_at": connector.last_sync_at,
        "last_status": connector.last_status,
        "last_error": connector.last_error,
        "last_event_count": connector.last_event_count,
        "created_at": connector.created_at,
        "updated_at": connector.updated_at,
    }


def sync_all_due_connectors(settings: Settings | None = None) -> list[dict[str, Any]]:
    """Background-friendly sweep: sync every enabled due connector."""
    from app.db.session import SessionLocal

    settings = settings or get_settings()
    results: list[dict[str, Any]] = []
    with SessionLocal() as db:
        connectors = list(
            db.execute(select(Connector).where(Connector.enabled.is_(True))).scalars().all()
        )
        now = to_naive_utc(utcnow())
        for connector in connectors:
            if connector.source_type == "webhook":
                continue
            if connector.last_sync_at is not None:
                due_at = connector.last_sync_at + timedelta(
                    seconds=max(30, connector.sync_interval_seconds)
                )
                if due_at > now:
                    continue
            results.append(run_connector_sync(db, connector, settings))
    return results
