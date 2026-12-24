#!/usr/bin/env python
"""Productization tests: auth/RBAC/tenancy, connectors, playbooks, alerts, hosting."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, '.')

from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import text

from backend.app.main import app
from app.core.config import Settings, get_settings
from app.db.session import SessionLocal, engine, init_db
from app.models.notification import NotificationChannel
from app.services.connectors import (
    map_cloudtrail_record,
    map_entra_record,
    map_google_record,
    map_sysmon_record,
    sigv4_headers,
)
from app.services.notifications import mask_config, merge_masked_config

client = TestClient(app)
init_db()

AUTH_SECRET = "product-test-secret-0123456789abcdefghijklmnopqrstuvwxyz"
MASK = "\u2022" * 8
CTX: dict = {}

TRACKED_ENV = (
    "AUTH_ENABLED",
    "AUTH_SECRET",
    "ACCESS_TOKEN_MINUTES",
    "ALLOW_PUBLIC_SIGNUP",
    "PASSWORD_MIN_LENGTH",
    "PLAYBOOKS_ENABLED",
    "RESPONSE_DRY_RUN",
    "RESPONSE_WEBHOOK_URL",
    "NOTIFICATIONS_ENABLED",
    "NOTIFICATION_MIN_SEVERITY",
    "CONNECTOR_SYNC_ENABLED",
)
_ORIGINAL_ENV = {key: os.environ.get(key) for key in TRACKED_ENV}


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _apply_env(**updates: str) -> None:
    for key, value in updates.items():
        os.environ[key] = value
    get_settings.cache_clear()


def _restore_env() -> None:
    for key, value in _ORIGINAL_ENV.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    get_settings.cache_clear()


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _assert_status(response, expected: int, label: str = "request") -> None:
    assert response.status_code == expected, (
        f"{label}: expected {expected}, got {response.status_code}: {response.text[:600]}"
    )


def _single_event(
    event_id: str,
    username: str,
    *,
    timestamp: str = "2026-12-20T08:00:00Z",
    event_type: str = "login_failed",
    source_ip: str = "198.51.100.200",
    hostname: str = "ws-product",
) -> dict:
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "hostname": hostname,
        "resource": None,
        "status": "failure" if event_type == "login_failed" else "success",
        "metadata": {"source": "product-test"},
    }


class _FakeResponse:
    status_code = 200

    def raise_for_status(self) -> None:
        return None


class _FakeSMTP:
    instances: list["_FakeSMTP"] = []

    def __init__(self, host: str, port: int, timeout: float = 15) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.started_tls = False
        self.login_args = None
        self.messages: list = []
        _FakeSMTP.instances.append(self)

    def __enter__(self) -> "_FakeSMTP":
        return self

    def __exit__(self, *_exc) -> bool:
        return False

    def starttls(self) -> None:
        self.started_tls = True

    def login(self, username: str, password: str) -> None:
        self.login_args = (username, password)

    def send_message(self, message) -> None:
        self.messages.append(message)


# ----------------------------------------------------------------------
# Local mode and authentication
# ----------------------------------------------------------------------


def test_local_mode_defaults() -> None:
    _apply_env(AUTH_ENABLED="false")
    status = client.get("/api/v1/auth/status")
    _assert_status(status, 200, "auth status")
    body = status.json()
    assert body["local_mode"] is True and body["auth_required"] is False, body

    me = client.get("/api/v1/auth/me")
    _assert_status(me, 200, "auth me")
    me_body = me.json()
    assert me_body["auth_required"] is False
    assert me_body["user"]["role"] == "admin"
    assert me_body["user"]["tenant_id"] == "default"
    assert me_body["tenant"]["id"] == "default"

    # Local single-user mode keeps the existing endpoints open.
    _assert_status(client.get("/api/v1/incidents"), 200, "local incidents")
    _assert_status(client.get("/api/v1/users"), 200, "local users")
    _assert_status(client.get("/api/v1/connectors"), 200, "local connectors")
    playbooks = client.get("/api/v1/playbooks")
    _assert_status(playbooks, 200, "local playbooks")
    names = {item["name"] for item in playbooks.json()}
    assert "Alert on high-severity incidents" in names, names
    assert "Contain suspected compromised identity" in names, names

    register = client.post(
        "/api/v1/auth/register",
        json={
            "organization": "Local Org",
            "email": "local-register@product.test",
            "password": "LocalPass!123",
        },
    )
    assert register.status_code == 400, register.text
    print("PASS: test_local_mode_defaults")


def test_auth_registration_and_login() -> None:
    suffix = uuid.uuid4().hex[:8]
    CTX["suffix"] = suffix
    _apply_env(
        AUTH_ENABLED="true",
        AUTH_SECRET=AUTH_SECRET,
        ACCESS_TOKEN_MINUTES="60",
        ALLOW_PUBLIC_SIGNUP="true",
        PASSWORD_MIN_LENGTH="8",
        PLAYBOOKS_ENABLED="true",
        RESPONSE_DRY_RUN="true",
        RESPONSE_WEBHOOK_URL="",
        NOTIFICATIONS_ENABLED="true",
        NOTIFICATION_MIN_SEVERITY="high",
        CONNECTOR_SYNC_ENABLED="false",
    )

    status = client.get("/api/v1/auth/status")
    _assert_status(status, 200, "hosted auth status")
    status_body = status.json()
    assert status_body["auth_required"] is True
    assert status_body["local_mode"] is False
    assert status_body["signup_enabled"] is True

    for path in (
        "/api/v1/incidents",
        "/api/v1/users",
        "/api/v1/connectors",
        "/api/v1/playbooks",
        "/api/v1/auth/me",
    ):
        assert client.get(path).status_code == 401, path
    assert client.get("/healthz").status_code == 200
    assert client.get(
        "/api/v1/incidents", headers={"Authorization": "Bearer not.a.valid.token"}
    ).status_code == 401
    assert client.get(
        "/api/v1/incidents", headers={"X-API-Key": "csk_invalid"}
    ).status_code == 401

    password = "ProductPass!123"
    email_a = f"admin-a-{suffix}@product.test"
    email_b = f"admin-b-{suffix}@product.test"

    short = client.post(
        "/api/v1/auth/register",
        json={
            "organization": f"Short Password {suffix}",
            "email": f"short-{suffix}@product.test",
            "password": "short",
        },
    )
    assert short.status_code == 400, short.text

    reg_a = client.post(
        "/api/v1/auth/register",
        json={
            "organization": f"Product Alpha {suffix}",
            "email": email_a,
            "name": "Alpha Admin",
            "password": password,
        },
    )
    _assert_status(reg_a, 200, "register A")
    a = reg_a.json()
    assert a["access_token"] and a["token_type"] == "bearer"
    assert a["user"]["role"] == "admin" and a["user"]["email"] == email_a
    assert a["tenant"]["id"] != "default"
    assert a["user"]["tenant_id"] == a["tenant"]["id"]

    reg_b = client.post(
        "/api/v1/auth/register",
        json={
            "organization": f"Product Beta {suffix}",
            "email": email_b,
            "name": "Beta Admin",
            "password": password,
        },
    )
    _assert_status(reg_b, 200, "register B")
    b = reg_b.json()
    assert b["tenant"]["id"] != a["tenant"]["id"]
    assert b["user"]["role"] == "admin"

    CTX.update(
        {
            "tenant_a": a["tenant"]["id"],
            "tenant_b": b["tenant"]["id"],
            "admin_a_token": a["access_token"],
            "admin_b_token": b["access_token"],
            "admin_a_email": email_a,
            "admin_b_email": email_b,
            "admin_a_id": a["user"]["id"],
            "admin_b_id": b["user"]["id"],
            "password": password,
            "tenant_a_event_id": f"evt-product-{suffix}-fail-0",
        }
    )

    duplicate = client.post(
        "/api/v1/auth/register",
        json={
            "organization": "Duplicate Org",
            "email": email_a,
            "password": password,
        },
    )
    assert duplicate.status_code == 409, duplicate.text

    assert client.post(
        "/api/v1/auth/login", json={"email": email_a, "password": "wrong-password"}
    ).status_code == 401
    assert client.post(
        "/api/v1/auth/login",
        json={"email": f"nobody-{suffix}@product.test", "password": password},
    ).status_code == 401

    login = client.post(
        "/api/v1/auth/login", json={"email": email_a, "password": password}
    )
    _assert_status(login, 200, "login A")
    login_body = login.json()
    assert login_body["user"]["email"] == email_a

    me = client.get("/api/v1/auth/me", headers=_headers(login_body["access_token"]))
    _assert_status(me, 200, "me A")
    me_body = me.json()
    assert me_body["auth_required"] is True
    assert me_body["user"]["email"] == email_a
    assert me_body["tenant"]["id"] == CTX["tenant_a"]
    print("PASS: test_auth_registration_and_login")


def test_rbac_and_user_management() -> None:
    suffix = CTX["suffix"]
    admin_headers = _headers(CTX["admin_a_token"])
    admin_b_headers = _headers(CTX["admin_b_token"])

    def create_user(email: str, role: str, password: str = "MemberPass!123") -> dict:
        response = client.post(
            "/api/v1/users",
            json={
                "email": email,
                "name": email.split("@")[0],
                "password": password,
                "role": role,
            },
            headers=admin_headers,
        )
        _assert_status(response, 200, f"create {role} user")
        return response.json()

    analyst_email = f"analyst-{suffix}@product.test"
    viewer_email = f"viewer-{suffix}@product.test"
    analyst = create_user(analyst_email, "analyst")
    viewer = create_user(viewer_email, "viewer")
    assert analyst["role"] == "analyst" and analyst["tenant_id"] == CTX["tenant_a"]
    assert viewer["role"] == "viewer" and viewer["tenant_id"] == CTX["tenant_a"]

    dup = client.post(
        "/api/v1/users",
        json={"email": analyst_email, "password": "MemberPass!123", "role": "analyst"},
        headers=admin_headers,
    )
    assert dup.status_code == 409, dup.text
    short = client.post(
        "/api/v1/users",
        json={
            "email": f"short-member-{suffix}@product.test",
            "password": "short",
            "role": "analyst",
        },
        headers=admin_headers,
    )
    assert short.status_code == 400, short.text
    bad_role = client.post(
        "/api/v1/users",
        json={
            "email": f"bad-role-{suffix}@product.test",
            "password": "MemberPass!123",
            "role": "owner",
        },
        headers=admin_headers,
    )
    assert bad_role.status_code == 422, bad_role.text

    login_analyst = client.post(
        "/api/v1/auth/login", json={"email": analyst_email, "password": "MemberPass!123"}
    )
    _assert_status(login_analyst, 200, "analyst login")
    analyst_token = login_analyst.json()["access_token"]
    login_viewer = client.post(
        "/api/v1/auth/login", json={"email": viewer_email, "password": "MemberPass!123"}
    )
    _assert_status(login_viewer, 200, "viewer login")
    viewer_token = login_viewer.json()["access_token"]
    CTX.update(
        {
            "analyst_token": analyst_token,
            "viewer_token": viewer_token,
            "analyst_email": analyst_email,
            "viewer_email": viewer_email,
            "analyst_id": analyst["id"],
            "viewer_id": viewer["id"],
        }
    )
    analyst_headers = _headers(analyst_token)
    viewer_headers = _headers(viewer_token)

    users = client.get("/api/v1/users", headers=admin_headers)
    _assert_status(users, 200, "list users A")
    emails = {item["email"] for item in users.json()}
    assert {CTX["admin_a_email"], analyst_email, viewer_email} <= emails
    assert all(item["tenant_id"] == CTX["tenant_a"] for item in users.json())

    users_b = client.get("/api/v1/users", headers=admin_b_headers)
    _assert_status(users_b, 200, "list users B")
    emails_b = {item["email"] for item in users_b.json()}
    assert CTX["admin_b_email"] in emails_b
    assert CTX["admin_a_email"] not in emails_b and analyst_email not in emails_b

    cross_patch = client.patch(
        f"/api/v1/users/{analyst['id']}",
        json={"role": "viewer"},
        headers=admin_b_headers,
    )
    assert cross_patch.status_code == 404, cross_patch.text
    cross_deactivate = client.patch(
        f"/api/v1/users/{CTX['admin_a_id']}",
        json={"is_active": False},
        headers=admin_b_headers,
    )
    assert cross_deactivate.status_code == 404, cross_deactivate.text

    # Role enforcement (server-side).
    assert client.get("/api/v1/users", headers=analyst_headers).status_code == 403
    assert client.post(
        "/api/v1/users",
        json={
            "email": f"denied-{suffix}@product.test",
            "password": "MemberPass!123",
            "role": "viewer",
        },
        headers=analyst_headers,
    ).status_code == 403
    assert client.post(
        "/api/v1/connectors",
        json={"name": "nope", "source_type": "webhook", "config": {}},
        headers=analyst_headers,
    ).status_code == 403
    assert client.get("/api/v1/audit-log", headers=analyst_headers).status_code == 403
    assert client.get("/api/v1/incidents", headers=analyst_headers).status_code == 200
    assert client.get("/api/v1/connectors", headers=analyst_headers).status_code == 200

    assert client.get("/api/v1/incidents", headers=viewer_headers).status_code == 200
    assert client.post(
        "/api/v1/events",
        json=_single_event(f"evt-viewer-{suffix}", "viewer-attempt"),
        headers=viewer_headers,
    ).status_code == 403
    assert client.patch(
        "/api/v1/incidents/does-not-matter",
        json={"status": "reviewing"},
        headers=viewer_headers,
    ).status_code == 403
    assert client.get("/api/v1/users", headers=viewer_headers).status_code == 403
    assert client.post(
        "/api/v1/playbooks",
        json={
            "name": "viewer pb",
            "actions": [{"type": "generate_report", "params": {}}],
        },
        headers=viewer_headers,
    ).status_code == 403

    # Admin safeguards.
    self_deactivate = client.patch(
        f"/api/v1/users/{CTX['admin_a_id']}",
        json={"is_active": False},
        headers=admin_headers,
    )
    assert self_deactivate.status_code == 400, self_deactivate.text

    deactivate = client.patch(
        f"/api/v1/users/{viewer['id']}",
        json={"is_active": False},
        headers=admin_headers,
    )
    _assert_status(deactivate, 200, "deactivate viewer")
    assert deactivate.json()["is_active"] is False
    assert client.get("/api/v1/incidents", headers=viewer_headers).status_code == 401
    assert client.post(
        "/api/v1/auth/login", json={"email": viewer_email, "password": "MemberPass!123"}
    ).status_code == 403

    reactivate = client.patch(
        f"/api/v1/users/{viewer['id']}",
        json={"is_active": True},
        headers=admin_headers,
    )
    _assert_status(reactivate, 200, "reactivate viewer")
    relogin = client.post(
        "/api/v1/auth/login", json={"email": viewer_email, "password": "MemberPass!123"}
    )
    _assert_status(relogin, 200, "viewer relogin")
    CTX["viewer_token"] = relogin.json()["access_token"]
    print("PASS: test_rbac_and_user_management")


def test_api_keys_and_audit_log() -> None:
    suffix = CTX["suffix"]
    admin_headers = _headers(CTX["admin_a_token"])
    admin_b_headers = _headers(CTX["admin_b_token"])

    create = client.post(
        "/api/v1/api-keys",
        json={"name": "Product automation", "role": "analyst"},
        headers=admin_headers,
    )
    _assert_status(create, 200, "create api key")
    body = create.json()
    key = body["api_key"]
    record = body["record"]
    assert key.startswith("csk_") and len(key) > 20
    assert record["prefix"] == key[:12]
    assert record["role"] == "analyst" and record["is_active"] is True

    key_headers = {"X-API-Key": key}
    assert client.get("/api/v1/incidents", headers=key_headers).status_code == 200
    assert client.get("/api/v1/users", headers=key_headers).status_code == 403
    me = client.get("/api/v1/auth/me", headers=key_headers)
    _assert_status(me, 200, "api key me")
    me_body = me.json()
    assert me_body["user"]["role"] == "analyst"
    assert me_body["user"]["email"].startswith("api-key:")
    assert me_body["tenant"]["id"] == CTX["tenant_a"]

    listing = client.get("/api/v1/api-keys", headers=admin_headers)
    _assert_status(listing, 200, "list api keys")
    assert key not in listing.text
    assert any(
        item["id"] == record["id"] and item["prefix"] == record["prefix"]
        for item in listing.json()
    )

    assert client.delete(
        f"/api/v1/api-keys/{record['id']}",
        headers=_headers(CTX["analyst_token"]),
    ).status_code == 403

    create_b = client.post(
        "/api/v1/api-keys",
        json={"name": "Beta automation", "role": "viewer"},
        headers=admin_b_headers,
    )
    _assert_status(create_b, 200, "create API key B")
    key_b_id = create_b.json()["record"]["id"]
    assert client.delete(
        f"/api/v1/api-keys/{key_b_id}", headers=admin_headers
    ).status_code == 404
    assert key_b_id not in {
        item["id"] for item in client.get("/api/v1/api-keys", headers=admin_headers).json()
    }

    revoke = client.delete(f"/api/v1/api-keys/{record['id']}", headers=admin_headers)
    _assert_status(revoke, 200, "revoke api key")
    assert revoke.json()["is_active"] is False
    assert client.get("/api/v1/incidents", headers=key_headers).status_code == 401

    audit = client.get("/api/v1/audit-log", headers=admin_headers)
    _assert_status(audit, 200, "audit log A")
    entries = audit.json()
    actions = {entry["action"] for entry in entries}
    for expected in (
        "auth.register",
        "auth.login",
        "user.create",
        "user.update",
        "api_key.create",
        "api_key.revoke",
    ):
        assert expected in actions, (expected, actions)
    assert any(entry["target"] == record["prefix"] for entry in entries)

    audit_b = client.get("/api/v1/audit-log", headers=admin_b_headers)
    _assert_status(audit_b, 200, "audit log B")
    assert CTX["admin_a_email"] not in audit_b.text
    assert CTX["analyst_email"] not in audit_b.text
    print("PASS: test_api_keys_and_audit_log")


# ----------------------------------------------------------------------
# Live log connectors
# ----------------------------------------------------------------------


def test_connectors() -> None:
    suffix = CTX["suffix"]
    admin_headers = _headers(CTX["admin_a_token"])
    analyst_headers = _headers(CTX["analyst_token"])
    viewer_headers = _headers(CTX["viewer_token"])

    # --- Vendor mapping units -----------------------------------------
    entra = map_entra_record(
        {
            "id": "entra-evt-1",
            "createdDateTime": "2026-12-20T10:00:00Z",
            "userPrincipalName": "alice@contoso.test",
            "ipAddress": "203.0.113.5",
            "appDisplayName": "Office 365",
            "clientAppUsed": "Browser",
            "conditionalAccessStatus": "failure",
            "riskLevelDuringSignIn": "high",
            "status": {"errorCode": 50126},
            "deviceDetail": {"displayName": "LAPTOP-1"},
            "location": {"countryOrRegion": "NL", "city": "Amsterdam"},
        }
    )
    assert entra["event_type"] == "login_failed" and entra["status"] == "failure"
    assert entra["event_id"] == "entra-evt-1"
    assert entra["username"] == "alice@contoso.test"
    assert entra["hostname"] == "LAPTOP-1" and entra["resource"] == "Office 365"
    assert entra["source_ip"] == "203.0.113.5"
    assert entra["metadata"]["geo_country"] == "NL"
    assert entra["metadata"]["error_code"] == "50126"

    ct_login = map_cloudtrail_record(
        {
            "eventID": "ct-evt-1",
            "eventTime": "2026-12-20T10:01:00Z",
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.10",
            "errorCode": "FailedAuthentication",
            "userIdentity": {"type": "IAMUser", "userName": "aws-admin"},
            "recipientAccountId": "123456789012",
        }
    )
    assert ct_login["event_type"] == "login_failed" and ct_login["status"] == "failure"
    assert ct_login["username"] == "aws-admin" and ct_login["hostname"] == "aws-us-east-1"
    assert ct_login["event_id"] == "ct-evt-1"

    ct_read = map_cloudtrail_record(
        {
            "eventID": "ct-evt-2",
            "eventTime": "2026-12-20T10:02:00Z",
            "eventName": "GetObject",
            "eventSource": "s3.amazonaws.com",
            "awsRegion": "eu-west-1",
            "sourceIPAddress": "198.51.100.11",
            "userIdentity": {"type": "IAMUser", "userName": "analyst"},
            "requestParameters": {"bucketName": "prod-data", "key": "finance/q4.csv"},
        }
    )
    assert ct_read["event_type"] == "file_access"
    assert ct_read["resource"] == "s3://prod-data/finance/q4.csv"

    ct_priv = map_cloudtrail_record(
        {
            "eventID": "ct-evt-3",
            "eventTime": "2026-12-20T10:03:00Z",
            "eventName": "CreateAccessKey",
            "eventSource": "iam.amazonaws.com",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.11",
            "userIdentity": {"type": "IAMUser", "userName": "ops"},
        }
    )
    assert ct_priv["event_type"] == "privilege_change"

    google_login = map_google_record(
        {
            "id": {
                "time": "2026-12-20T10:04:00Z",
                "uniqueQualifier": "g-evt-1",
                "applicationName": "login",
            },
            "actor": {"email": "guser@example.test", "callerType": "USER"},
            "ipAddress": "203.0.113.20",
            "events": [
                {
                    "type": "login",
                    "name": "login_failure",
                    "parameters": [{"name": "login_type", "value": "google_password"}],
                }
            ],
        }
    )
    assert google_login["event_type"] == "login_failed"
    assert google_login["username"] == "guser@example.test"
    assert google_login["hostname"] == "google-login"
    assert google_login["resource"] == "login_failure"

    google_drive = map_google_record(
        {
            "id": {
                "time": "2026-12-20T10:05:00Z",
                "uniqueQualifier": "g-evt-2",
                "applicationName": "drive",
            },
            "actor": {"email": "guser@example.test", "callerType": "USER"},
            "ipAddress": "203.0.113.20",
            "applicationName": "drive",
            "events": [
                {
                    "type": "access",
                    "name": "view",
                    "parameters": [{"name": "doc_title", "value": "Board Deck"}],
                }
            ],
        }
    )
    assert google_drive["event_type"] == "file_access"
    assert google_drive["resource"] == "Board Deck"

    sysmon = map_sysmon_record(
        {
            "RecordID": "555",
            "EventID": 4625,
            "SubjectUserName": "CORP\\bob",
            "Computer": "WIN-DC-01",
            "UtcTime": "2026-12-20T10:04:00Z",
            "IpAddress": "198.51.100.33",
            "Image": "C:\\Windows\\System32\\svchost.exe",
        }
    )
    assert sysmon["event_type"] == "login_failed"
    assert sysmon["username"] == "bob"
    assert sysmon["hostname"] == "WIN-DC-01"
    assert sysmon["source_ip"] == "198.51.100.33"
    assert sysmon["event_id"] == "sysmon-555"
    assert sysmon["metadata"]["windows_event_id"] == "4625"
    assert sysmon["metadata"]["channel"]

    sigv4 = sigv4_headers(
        method="POST",
        url="https://cloudtrail.us-east-1.amazonaws.com/",
        service="cloudtrail",
        region="us-east-1",
        access_key="AKIAEXAMPLE123",
        secret_key="test-secret-key",
        body=b'{"MaxResults":5}',
        session_token="session-token",
        extra_headers={"content-type": "application/x-amz-json-1.1"},
    )
    assert sigv4["Authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/"
    )
    assert "/us-east-1/cloudtrail/aws4_request" in sigv4["Authorization"]
    assert "SignedHeaders=" in sigv4["Authorization"]
    assert "Signature=" in sigv4["Authorization"]
    assert sigv4["x-amz-security-token"] == "session-token"
    assert sigv4["x-amz-date"]
    assert sigv4["host"] == "cloudtrail.us-east-1.amazonaws.com"

    # --- Sysmon drop-folder connector ---------------------------------
    tmpdir = tempfile.mkdtemp(prefix="cs-product-sysmon-")
    CTX["tmpdir"] = tmpdir
    Path(tmpdir, "sysmon-01.jsonl").write_text(
        json.dumps(
            {
                "RecordID": "2001",
                "EventID": 4625,
                "SubjectUserName": "CORP\\win-user-a",
                "Computer": "WIN-A",
                "UtcTime": "2026-12-20T10:00:00Z",
                "IpAddress": "198.51.100.61",
            }
        )
        + "\n"
        + json.dumps(
            {
                "RecordID": "2002",
                "EventID": 4624,
                "SubjectUserName": "CORP\\win-user-a",
                "Computer": "WIN-A",
                "UtcTime": "2026-12-20T10:01:00Z",
                "IpAddress": "198.51.100.61",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    create_sysmon = client.post(
        "/api/v1/connectors",
        json={
            "name": f"Sysmon folder {suffix}",
            "source_type": "sysmon_file",
            "config": {"directory": tmpdir},
            "enabled": True,
            "sync_interval_seconds": 60,
        },
        headers=admin_headers,
    )
    _assert_status(create_sysmon, 200, "create sysmon connector")
    sysmon_connector = create_sysmon.json()["connector"]
    assert sysmon_connector["source_type"] == "sysmon_file"
    assert sysmon_connector["config"]["directory"] == tmpdir
    assert sysmon_connector["last_status"] == "never"
    sysmon_id = sysmon_connector["id"]
    CTX["sysmon_connector_id"] = sysmon_id

    sync1 = client.post(f"/api/v1/connectors/{sysmon_id}/sync", headers=analyst_headers)
    _assert_status(sync1, 200, "sync sysmon 1")
    first = sync1.json()
    assert first["status"] == "ok" and first["accepted"] == 2, first
    assert first["duplicates"] == 0 and first["rejected"] == 0, first

    events = client.get("/api/v1/events?username=win-user-a", headers=admin_headers)
    _assert_status(events, 200, "sysmon events")
    assert len(events.json()) == 2, events.json()
    assert {item["event_type"] for item in events.json()} == {
        "login_failed",
        "login_success",
    }

    sync2 = client.post(f"/api/v1/connectors/{sysmon_id}/sync", headers=analyst_headers)
    _assert_status(sync2, 200, "sync sysmon 2")
    second = sync2.json()
    assert second["status"] == "ok" and second["accepted"] == 0, second
    assert second["total_rows"] == 0, second

    Path(tmpdir, "sysmon-02.json").write_text(
        json.dumps(
            {
                "RecordID": "2003",
                "EventID": 4672,
                "SubjectUserName": "CORP\\win-user-b",
                "Computer": "WIN-B",
                "UtcTime": "2026-12-20T10:05:00Z",
            }
        ),
        encoding="utf-8",
    )
    sync3 = client.post(f"/api/v1/connectors/{sysmon_id}/sync", headers=analyst_headers)
    _assert_status(sync3, 200, "sync sysmon 3")
    third = sync3.json()
    assert third["status"] == "ok" and third["accepted"] == 1, third

    incidents = client.get("/api/v1/incidents", headers=admin_headers)
    _assert_status(incidents, 200, "incidents after sysmon")
    medium = [
        item
        for item in incidents.json()
        if item["account"] == "win-user-b" and "ACCESS-001" in item["rule_ids"]
    ]
    assert medium, incidents.json()
    assert medium[0]["severity"] == "medium"
    CTX["medium_incident_id"] = medium[0]["incident_id"]

    listed = client.get("/api/v1/connectors", headers=admin_headers)
    _assert_status(listed, 200, "list connectors")
    row = next(item for item in listed.json() if item["id"] == sysmon_id)
    assert row["last_status"] == "ok" and row["last_event_count"] == 1
    assert row["last_sync_at"]
    assert client.post(
        f"/api/v1/connectors/{sysmon_id}/sync", headers=viewer_headers
    ).status_code == 403

    updated = client.patch(
        f"/api/v1/connectors/{sysmon_id}",
        json={"name": f"Sysmon folder renamed {suffix}"},
        headers=admin_headers,
    )
    _assert_status(updated, 200, "update connector")
    assert updated.json()["name"] == f"Sysmon folder renamed {suffix}"

    # --- Connector failure is isolated and recorded -------------------
    entra_connector = client.post(
        "/api/v1/connectors",
        json={"name": "Entra incomplete", "source_type": "entra", "config": {}},
        headers=admin_headers,
    )
    _assert_status(entra_connector, 200, "create incomplete entra connector")
    entra_id = entra_connector.json()["connector"]["id"]
    failed_sync = client.post(
        f"/api/v1/connectors/{entra_id}/sync", headers=analyst_headers
    )
    _assert_status(failed_sync, 200, "failed entra sync")
    failed_body = failed_sync.json()
    assert failed_body["status"] == "error", failed_body
    assert "requires" in (failed_body["error"] or ""), failed_body
    listed = client.get("/api/v1/connectors", headers=admin_headers).json()
    failed_row = next(item for item in listed if item["id"] == entra_id)
    assert failed_row["last_status"] == "error" and failed_row["last_error"]

    delete_entra = client.delete(
        f"/api/v1/connectors/{entra_id}", headers=admin_headers
    )
    _assert_status(delete_entra, 200, "delete entra connector")
    assert all(
        item["id"] != entra_id
        for item in client.get("/api/v1/connectors", headers=admin_headers).json()
    )

    # --- Webhook / log-forwarder connector ----------------------------
    wh_create = client.post(
        "/api/v1/connectors",
        json={
            "name": f"Product forwarder {suffix}",
            "source_type": "webhook",
            "config": {"source_name": "product-test"},
        },
        headers=admin_headers,
    )
    _assert_status(wh_create, 200, "create webhook connector")
    wh_body = wh_create.json()
    wh_connector = wh_body["connector"]
    wh_token = wh_body["ingest_token"]
    wh_url = wh_body["ingest_url"]
    assert wh_token.startswith("csi_")
    assert wh_url == f"/api/v1/connectors/webhook/{wh_token}"
    assert wh_token not in json.dumps(wh_connector)
    CTX["webhook_connector_id"] = wh_connector["id"]
    CTX["webhook_ingest_url"] = wh_url

    push_event = _single_event(
        f"evt-webhook-{suffix}-1",
        "webhook-user",
        timestamp="2026-12-20T11:00:00Z",
        source_ip="198.51.100.70",
        hostname="ws-webhook",
    )
    push = client.post(wh_url, json=push_event)
    _assert_status(push, 200, "webhook push")
    push_body = push.json()
    assert push_body["accepted"] == 1 and push_body["duplicates"] == 0, push_body
    assert push_body["rejected"] == 0

    push_again = client.post(wh_url, json=push_event)
    _assert_status(push_again, 200, "webhook duplicate")
    assert push_again.json()["accepted"] == 0
    assert push_again.json()["duplicates"] == 1

    assert client.post(
        "/api/v1/connectors/webhook/csi_not-a-real-token", json=push_event
    ).status_code == 401
    pushed_events = client.get(
        "/api/v1/events?username=webhook-user", headers=admin_headers
    ).json()
    assert len(pushed_events) == 1
    assert pushed_events[0]["event_id"] == push_event["event_id"]

    rotate = client.post(
        f"/api/v1/connectors/{wh_connector['id']}/rotate-token", headers=admin_headers
    )
    _assert_status(rotate, 200, "rotate webhook token")
    rotated = rotate.json()
    new_token = rotated["ingest_token"]
    new_url = rotated["ingest_url"]
    assert new_token.startswith("csi_") and new_token != wh_token
    assert new_url == f"/api/v1/connectors/webhook/{new_token}"
    assert client.post(wh_url, json=push_event).status_code == 401

    new_push_event = _single_event(
        f"evt-webhook-{suffix}-2",
        "webhook-user",
        timestamp="2026-12-20T11:05:00Z",
        source_ip="198.51.100.70",
        hostname="ws-webhook",
    )
    new_push = client.post(new_url, json=new_push_event)
    _assert_status(new_push, 200, "webhook push after rotate")
    assert new_push.json()["accepted"] == 1

    disable = client.patch(
        f"/api/v1/connectors/{wh_connector['id']}",
        json={"enabled": False},
        headers=admin_headers,
    )
    _assert_status(disable, 200, "disable webhook connector")
    disabled_push = client.post(
        new_url,
        json=_single_event(
            f"evt-webhook-{suffix}-3",
            "webhook-user",
            timestamp="2026-12-20T11:06:00Z",
        ),
    )
    assert disabled_push.status_code == 403, disabled_push.text

    listed = client.get("/api/v1/connectors", headers=admin_headers)
    _assert_status(listed, 200, "list connectors after webhook")
    assert "token_hash" not in listed.text
    assert new_token not in listed.text and wh_token not in listed.text
    print("PASS: test_connectors")


# ----------------------------------------------------------------------
# Alerts, playbooks, and response actions
# ----------------------------------------------------------------------


def test_playbooks_and_alerts() -> None:
    suffix = CTX["suffix"]
    admin_headers = _headers(CTX["admin_a_token"])
    analyst_headers = _headers(CTX["analyst_token"])
    viewer_headers = _headers(CTX["viewer_token"])
    medium_id = CTX["medium_incident_id"]

    # --- Masking helpers ----------------------------------------------
    masked = mask_config(
        {
            "host": "smtp.example.test",
            "password": "smtp-secret",
            "client_secret": "abc",
            "api_token": "tok",
            "port": 587,
        }
    )
    assert masked["password"] == MASK and masked["client_secret"] == MASK
    assert masked["api_token"] == MASK
    assert masked["host"] == "smtp.example.test" and masked["port"] == 587
    merged = merge_masked_config(
        {"host": "new.example.test", "password": MASK},
        {"host": "old.example.test", "password": "kept-secret"},
    )
    assert merged == {"host": "new.example.test", "password": "kept-secret"}
    assert merge_masked_config({"password": "fresh"}, {"password": "kept"})[
        "password"
    ] == "fresh"

    # --- Alert channels -------------------------------------------------
    email_config = {
        "host": "smtp.example.test",
        "port": 587,
        "use_tls": True,
        "username": "smtp-user",
        "password": "smtp-secret",
        "from_address": "soc@product.test",
        "to_addresses": "oncall@product.test, soc@product.test",
    }
    email_resp = client.post(
        "/api/v1/notification-channels",
        json={
            "name": f"Product SOC email {suffix}",
            "channel_type": "email",
            "config": email_config,
            "enabled": True,
            "min_severity": "high",
        },
        headers=admin_headers,
    )
    _assert_status(email_resp, 200, "create email channel")
    email_channel = email_resp.json()
    assert email_channel["config"]["password"] == MASK
    assert email_channel["config"]["host"] == "smtp.example.test"
    email_id = email_channel["id"]
    with SessionLocal() as db:
        stored = db.get(NotificationChannel, email_id)
        assert stored is not None
        assert stored.config["password"] == "smtp-secret"

    patched_config = {**email_config, "password": MASK, "port": 2525}
    patch_resp = client.patch(
        f"/api/v1/notification-channels/{email_id}",
        json={"config": patched_config},
        headers=admin_headers,
    )
    _assert_status(patch_resp, 200, "patch email channel")
    assert patch_resp.json()["config"]["password"] == MASK
    assert patch_resp.json()["config"]["port"] == 2525
    with SessionLocal() as db:
        stored = db.get(NotificationChannel, email_id)
        assert stored is not None
        assert stored.config["password"] == "smtp-secret"
        assert stored.config["port"] == 2525

    slack_url = "https://hooks.slack.example.test/services/T000/B000/XXXX"
    teams_url = "https://outlook.office.example.test/webhook/teams-product"
    webhook_url = "https://alerts.example.test/cybershield-product"

    channel_specs = {
        "slack": {
            "name": f"Product SOC Slack {suffix}",
            "channel_type": "slack",
            "config": {"webhook_url": slack_url},
            "enabled": True,
            "min_severity": "high",
        },
        "teams": {
            "name": f"Product SOC Teams {suffix}",
            "channel_type": "teams",
            "config": {"webhook_url": teams_url},
            "enabled": True,
            "min_severity": "high",
        },
        "webhook": {
            "name": f"Product alert webhook {suffix}",
            "channel_type": "webhook",
            "config": {"url": webhook_url},
            "enabled": True,
            "min_severity": "low",
        },
    }
    channel_ids = {"email": email_id}
    channel_names = {"email": email_channel["name"]}
    for kind, spec in channel_specs.items():
        response = client.post(
            "/api/v1/notification-channels", json=spec, headers=admin_headers
        )
        _assert_status(response, 200, f"create {kind} channel")
        created = response.json()
        channel_ids[kind] = created["id"]
        channel_names[kind] = created["name"]
    CTX["channels"] = channel_ids
    CTX["channel_names"] = channel_names

    listed_channels = client.get(
        "/api/v1/notification-channels", headers=viewer_headers
    )
    _assert_status(listed_channels, 200, "list channels")
    assert "smtp-secret" not in listed_channels.text
    listed_email = next(
        item for item in listed_channels.json() if item["id"] == email_id
    )
    assert listed_email["config"]["password"] == MASK

    bad_email = client.post(
        "/api/v1/notification-channels",
        json={
            "name": "Bad email",
            "channel_type": "email",
            "config": {"host": "smtp.example.test"},
            "enabled": True,
            "min_severity": "high",
        },
        headers=admin_headers,
    )
    assert bad_email.status_code == 400, bad_email.text
    bad_slack = client.post(
        "/api/v1/notification-channels",
        json={
            "name": "Bad slack",
            "channel_type": "slack",
            "config": {"webhook_url": "ftp://bad.example.test"},
            "enabled": True,
            "min_severity": "high",
        },
        headers=admin_headers,
    )
    assert bad_slack.status_code == 400, bad_slack.text
    assert client.post(
        "/api/v1/notification-channels",
        json={
            "name": "Analyst channel",
            "channel_type": "webhook",
            "config": {"url": "https://analyst.example.test/hook"},
            "enabled": True,
            "min_severity": "high",
        },
        headers=analyst_headers,
    ).status_code == 403

    # --- Channel test sends with mocked SMTP / HTTP -------------------
    _FakeSMTP.instances.clear()
    with patch(
        "app.services.notifications.httpx.post", return_value=_FakeResponse()
    ) as mock_post, patch("app.services.notifications.smtplib.SMTP", _FakeSMTP):
        for kind, channel_id in channel_ids.items():
            response = client.post(
                f"/api/v1/notification-channels/{channel_id}/test",
                headers=analyst_headers,
            )
            _assert_status(response, 200, f"test {kind} channel")
            delivery = response.json()
            assert delivery["status"] == "delivered", delivery
            assert delivery["channel_id"] == channel_id
            assert delivery["subject"].startswith("[CyberShield AI] Test alert")
        assert len(mock_post.call_args_list) == 3
        posted_urls = [call.args[0] for call in mock_post.call_args_list]
        assert set(posted_urls) == {slack_url, teams_url, webhook_url}, posted_urls
        payloads = {call.args[0]: call.kwargs["json"] for call in mock_post.call_args_list}
        assert "Test alert" in payloads[slack_url]["text"]
        assert payloads[teams_url]["@type"] == "MessageCard"
        assert "title" in payloads[teams_url]
        assert {"subject", "body", "text"} <= set(payloads[webhook_url])
        assert len(_FakeSMTP.instances) == 1
        smtp = _FakeSMTP.instances[0]
        assert smtp.host == "smtp.example.test" and smtp.port == 2525
        assert smtp.started_tls is True
        assert smtp.login_args == ("smtp-user", "smtp-secret")
        assert len(smtp.messages) == 1
        assert "Test alert" in smtp.messages[0]["Subject"]

    with patch(
        "app.services.notifications.httpx.post",
        side_effect=RuntimeError("connection refused"),
    ):
        failed_test = client.post(
            f"/api/v1/notification-channels/{channel_ids['webhook']}/test",
            headers=analyst_headers,
        )
        _assert_status(failed_test, 200, "failed test delivery")
        failed_delivery = failed_test.json()
        assert failed_delivery["status"] == "failed", failed_delivery
        assert "connection refused" in failed_delivery["detail"]

    # --- Manual notify overrides the global minimum severity ----------
    assert client.post(
        f"/api/v1/incidents/{medium_id}/notify", headers=viewer_headers
    ).status_code == 403
    _FakeSMTP.instances.clear()
    with patch(
        "app.services.notifications.httpx.post", return_value=_FakeResponse()
    ) as mock_post, patch("app.services.notifications.smtplib.SMTP", _FakeSMTP):
        manual = client.post(
            f"/api/v1/incidents/{medium_id}/notify", headers=analyst_headers
        )
        _assert_status(manual, 200, "manual notify medium incident")
        manual_rows = manual.json()
        assert len(manual_rows) == 1, manual_rows
        assert manual_rows[0]["status"] == "delivered"
        assert manual_rows[0]["incident_id"] == medium_id
        assert manual_rows[0]["channel_id"] == channel_ids["webhook"]
        assert manual_rows[0]["channel_type"] == "webhook"
        assert len(mock_post.call_args_list) == 1
        manual_payload = mock_post.call_args.kwargs["json"]
        assert manual_payload["incident"]["incident_id"] == medium_id
        assert "MEDIUM incident" in manual_payload["subject"]
        assert _FakeSMTP.instances == []

    # --- Ingest a high-severity takeover; playbooks + alerts run ------
    base = datetime(2026, 12, 20, 9, 7, 0, tzinfo=timezone.utc)
    takeover_events = [
        {
            "event_id": f"evt-product-{suffix}-fail-{index}",
            "timestamp": (base + timedelta(seconds=20 * index)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "event_type": "login_failed",
            "username": "product-alice",
            "source_ip": "198.51.100.60",
            "hostname": "ws-product",
            "resource": None,
            "status": "failure",
            "metadata": {"auth_method": "password"},
        }
        for index in range(12)
    ]
    takeover_events.append(
        {
            "event_id": f"evt-product-{suffix}-success",
            "timestamp": "2026-12-20T09:12:00Z",
            "event_type": "login_success",
            "username": "product-alice",
            "source_ip": "198.51.100.60",
            "hostname": "ws-product",
            "resource": "workspace-main",
            "status": "success",
            "metadata": {"auth_method": "password"},
        }
    )
    _FakeSMTP.instances.clear()
    with patch(
        "app.services.notifications.httpx.post", return_value=_FakeResponse()
    ) as mock_post, patch("app.services.notifications.smtplib.SMTP", _FakeSMTP):
        ingest = client.post("/api/v1/events", json=takeover_events, headers=analyst_headers)
        _assert_status(ingest, 200, "ingest takeover events")
        ingest_body = ingest.json()
        assert ingest_body["accepted"] == 13 and ingest_body["rejected"] == 0, ingest_body
        assert len(mock_post.call_args_list) == 3, mock_post.call_args_list
        assert len(_FakeSMTP.instances) == 1
        assert "HIGH incident" in _FakeSMTP.instances[0].messages[0]["Subject"]

    incidents = client.get("/api/v1/incidents", headers=analyst_headers)
    _assert_status(incidents, 200, "incidents after takeover")
    matches = [
        item
        for item in incidents.json()
        if item["account"] == "product-alice"
        and item["source_ip"] == "198.51.100.60"
    ]
    assert len(matches) == 1, matches
    high = matches[0]
    assert high["severity"] == "high", high
    assert {"AUTH-001", "AUTH-003"} <= set(high["rule_ids"]), high
    high_id = high["incident_id"]
    CTX["high_incident_id"] = high_id

    detail = client.get(f"/api/v1/incidents/{high_id}", headers=analyst_headers)
    _assert_status(detail, 200, "high incident detail")
    assert detail.json()["findings"]

    actions_resp = client.get(
        f"/api/v1/response-actions?incident_id={high_id}", headers=analyst_headers
    )
    _assert_status(actions_resp, 200, "response actions")
    actions = actions_resp.json()
    by_type = {item["action_type"]: item for item in actions}
    for action_type in (
        "notify_channel",
        "generate_report",
        "disable_account",
        "revoke_sessions",
    ):
        assert action_type in by_type, (action_type, actions)
    assert "block_ip" not in by_type
    assert by_type["notify_channel"]["status"] == "executed"
    assert by_type["generate_report"]["status"] == "executed"
    assert by_type["disable_account"]["status"] == "pending_approval"
    assert by_type["disable_account"]["target"] == "product-alice"
    assert by_type["revoke_sessions"]["status"] == "pending_approval"
    assert by_type["revoke_sessions"]["target"] == "product-alice"
    notify_result = by_type["notify_channel"]["result"]
    assert len(notify_result["deliveries"]) == 4
    assert all(item["status"] == "delivered" for item in notify_result["deliveries"])
    report = by_type["generate_report"]["result"]["report"]
    assert report["incident_id"] == high_id and report["findings"]

    # Re-evaluating must not duplicate actions.
    again = client.post(
        "/api/v1/response-actions/evaluate",
        json={"incident_ids": [high_id]},
        headers=analyst_headers,
    )
    _assert_status(again, 200, "evaluate again")
    assert again.json() == [], again.json()
    after_count = len(
        client.get(
            f"/api/v1/response-actions?incident_id={high_id}", headers=analyst_headers
        ).json()
    )
    assert after_count == len(actions)

    deliveries_resp = client.get(
        "/api/v1/notification-deliveries?limit=500", headers=analyst_headers
    )
    _assert_status(deliveries_resp, 200, "delivery log")
    deliveries = deliveries_resp.json()
    incident_deliveries = [
        item for item in deliveries if item["incident_id"] == high_id
    ]
    assert len(incident_deliveries) == 4, incident_deliveries
    assert {item["channel_type"] for item in incident_deliveries} == {
        "email",
        "slack",
        "teams",
        "webhook",
    }
    assert all(item["status"] == "delivered" for item in incident_deliveries)
    assert all("HIGH incident" in item["subject"] for item in incident_deliveries)

    # --- Approval workflow (dry-run by default) -----------------------
    disable_action = by_type["disable_account"]
    revoke_action = by_type["revoke_sessions"]
    assert client.post(
        f"/api/v1/response-actions/{disable_action['id']}/approve",
        headers=analyst_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/response-actions/{disable_action['id']}/approve",
        headers=viewer_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/response-actions/{disable_action['id']}/reject",
        headers=analyst_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/response-actions/{disable_action['id']}/approve",
        headers=_headers(CTX["admin_b_token"]),
    ).status_code == 404

    approve = client.post(
        f"/api/v1/response-actions/{disable_action['id']}/approve",
        headers=admin_headers,
    )
    _assert_status(approve, 200, "approve disable_account")
    approved = approve.json()
    assert approved["status"] == "simulated", approved
    assert approved["result"]["dry_run"] is True
    assert approved["result"]["target"] == "product-alice"
    assert "Simulated" in approved["result"]["message"]
    assert approved["approved_by"] == CTX["admin_a_email"]
    assert approved["approved_at"] and approved["executed_at"]
    assert client.post(
        f"/api/v1/response-actions/{disable_action['id']}/approve",
        headers=admin_headers,
    ).status_code == 400

    reject = client.post(
        f"/api/v1/response-actions/{revoke_action['id']}/reject",
        headers=admin_headers,
    )
    _assert_status(reject, 200, "reject revoke_sessions")
    rejected = reject.json()
    assert rejected["status"] == "rejected"
    assert rejected["rejected_by"] == CTX["admin_a_email"]
    assert client.post(
        f"/api/v1/response-actions/{revoke_action['id']}/approve",
        headers=admin_headers,
    ).status_code == 400
    assert client.post(
        f"/api/v1/response-actions/{revoke_action['id']}/reject",
        headers=admin_headers,
    ).status_code == 400

    audit = client.get("/api/v1/audit-log?limit=500", headers=admin_headers).json()
    audit_actions = {entry["action"] for entry in audit}
    for expected in ("response.requested", "response.simulated", "response.rejected"):
        assert expected in audit_actions, (expected, audit_actions)

    # --- Playbook metadata and CRUD -----------------------------------
    action_types_resp = client.get(
        "/api/v1/playbooks/action-types", headers=viewer_headers
    )
    _assert_status(action_types_resp, 200, "action types")
    action_types = action_types_resp.json()
    assert {
        "notify_channel",
        "generate_report",
        "disable_account",
        "revoke_sessions",
        "block_ip",
        "isolate_host",
    } <= set(action_types)
    assert action_types["disable_account"]["high_impact"] is True
    assert action_types["isolate_host"]["high_impact"] is True
    assert action_types["notify_channel"]["high_impact"] is False
    assert action_types["generate_report"]["high_impact"] is False

    playbooks_resp = client.get("/api/v1/playbooks", headers=viewer_headers)
    _assert_status(playbooks_resp, 200, "list playbooks A")
    playbooks = playbooks_resp.json()
    starter_names = {item["name"] for item in playbooks}
    assert starter_names == {
        "Alert on high-severity incidents",
        "Contain suspected compromised identity",
        "Contain malicious AI agent activity",
    }, starter_names
    assert all(item["is_starter"] for item in playbooks)
    by_name = {item["name"]: item for item in playbooks}
    assert by_name["Alert on high-severity incidents"]["requires_approval"] is False
    assert by_name["Contain suspected compromised identity"]["requires_approval"] is True

    playbook_payload = {
        "name": f"Isolate test host {suffix}",
        "description": "Product test: isolate a host after approval.",
        "rule_ids": ["AUTH-003"],
        "min_severity": "high",
        "actions": [{"type": "isolate_host", "params": {"host": "host-product-01"}}],
        "requires_approval": True,
        "enabled": True,
    }
    assert client.post(
        "/api/v1/playbooks", json=playbook_payload, headers=analyst_headers
    ).status_code == 403
    bad_playbook = client.post(
        "/api/v1/playbooks",
        json={
            **playbook_payload,
            "actions": [{"type": "rm_rf", "params": {}}],
        },
        headers=admin_headers,
    )
    assert bad_playbook.status_code == 400, bad_playbook.text
    create_playbook = client.post(
        "/api/v1/playbooks", json=playbook_payload, headers=admin_headers
    )
    _assert_status(create_playbook, 200, "create playbook")
    custom_playbook = create_playbook.json()
    assert custom_playbook["is_starter"] is False
    assert custom_playbook["actions"][0]["type"] == "isolate_host"
    assert custom_playbook["requires_approval"] is True
    CTX["custom_playbook_id"] = custom_playbook["id"]
    CTX["custom_playbook_name"] = custom_playbook["name"]

    update_playbook = client.patch(
        f"/api/v1/playbooks/{custom_playbook['id']}",
        json={"description": "Updated description"},
        headers=admin_headers,
    )
    _assert_status(update_playbook, 200, "update playbook")
    assert update_playbook.json()["description"] == "Updated description"
    bad_update = client.patch(
        f"/api/v1/playbooks/{custom_playbook['id']}",
        json={"actions": [{"type": "rm_rf", "params": {}}]},
        headers=admin_headers,
    )
    assert bad_update.status_code == 400, bad_update.text
    print("PASS: test_playbooks_and_alerts")


# ----------------------------------------------------------------------
# Tenant isolation
# ----------------------------------------------------------------------


def test_tenant_isolation() -> None:
    admin_a = _headers(CTX["admin_a_token"])
    admin_b = _headers(CTX["admin_b_token"])
    high_id = CTX["high_incident_id"]

    incidents_b = client.get("/api/v1/incidents", headers=admin_b)
    _assert_status(incidents_b, 200, "incidents B")
    assert all(item["incident_id"] != high_id for item in incidents_b.json())
    assert all(item["account"] != "product-alice" for item in incidents_b.json())
    assert client.get(f"/api/v1/incidents/{high_id}", headers=admin_b).status_code == 404
    assert client.get(
        f"/api/v1/incidents/{high_id}/export", headers=admin_b
    ).status_code == 404

    events_b = client.get("/api/v1/events", headers=admin_b)
    _assert_status(events_b, 200, "events B before")
    assert events_b.json() == []

    # The same event_id can exist independently in two tenants.
    same_event = _single_event(
        CTX["tenant_a_event_id"],
        "tenant-b-user",
        timestamp="2026-12-20T08:30:00Z",
        source_ip="203.0.113.99",
        hostname="ws-b",
    )
    ingest_b = client.post("/api/v1/events", json=same_event, headers=admin_b)
    _assert_status(ingest_b, 200, "ingest B same event_id")
    ing_b = ingest_b.json()
    assert ing_b["accepted"] == 1 and ing_b["duplicates"] == 0, ing_b

    events_b_after = client.get("/api/v1/events", headers=admin_b).json()
    assert len(events_b_after) == 1
    assert events_b_after[0]["username"] == "tenant-b-user"
    assert events_b_after[0]["event_id"] == CTX["tenant_a_event_id"]
    events_a = client.get(
        "/api/v1/events?username=product-alice", headers=admin_a
    ).json()
    assert len(events_a) == 13

    metrics_b = client.get("/api/v1/metrics/summary", headers=admin_b)
    _assert_status(metrics_b, 200, "metrics B")
    metrics = metrics_b.json()
    assert metrics["total_events"] == 1, metrics
    assert metrics["high_severity_incidents"] == 0, metrics

    assert client.get("/api/v1/connectors", headers=admin_b).json() == []
    for method, path in (
        ("post", f"/api/v1/connectors/{CTX['sysmon_connector_id']}/sync"),
        ("delete", f"/api/v1/connectors/{CTX['sysmon_connector_id']}"),
        ("post", f"/api/v1/connectors/{CTX['webhook_connector_id']}/rotate-token"),
        ("patch", f"/api/v1/connectors/{CTX['webhook_connector_id']}"),
    ):
        kwargs = {"headers": admin_b}
        if method == "patch":
            kwargs["json"] = {"enabled": True}
        response = getattr(client, method)(path, **kwargs)
        assert response.status_code == 404, (method, path, response.text)

    assert client.get("/api/v1/notification-channels", headers=admin_b).json() == []
    assert client.get("/api/v1/notification-deliveries", headers=admin_b).json() == []
    assert client.patch(
        f"/api/v1/notification-channels/{CTX['channels']['email']}",
        json={"enabled": False},
        headers=admin_b,
    ).status_code == 404
    assert client.delete(
        f"/api/v1/notification-channels/{CTX['channels']['slack']}",
        headers=admin_b,
    ).status_code == 404
    assert client.post(
        f"/api/v1/notification-channels/{CTX['channels']['webhook']}/test",
        headers=admin_b,
    ).status_code == 404
    assert client.post(
        f"/api/v1/incidents/{high_id}/notify", headers=admin_b
    ).status_code == 404

    playbooks_b = client.get("/api/v1/playbooks", headers=admin_b).json()
    assert len(playbooks_b) == 3
    assert all(item["name"] != CTX["custom_playbook_name"] for item in playbooks_b)
    assert client.patch(
        f"/api/v1/playbooks/{CTX['custom_playbook_id']}",
        json={"enabled": False},
        headers=admin_b,
    ).status_code == 404
    assert client.delete(
        f"/api/v1/playbooks/{CTX['custom_playbook_id']}", headers=admin_b
    ).status_code == 404
    assert client.get("/api/v1/response-actions", headers=admin_b).json() == []

    audit_b = client.get("/api/v1/audit-log", headers=admin_b).text
    assert CTX["admin_a_email"] not in audit_b
    assert CTX["analyst_email"] not in audit_b
    print("PASS: test_tenant_isolation")


# ----------------------------------------------------------------------
# Live response webhook
# ----------------------------------------------------------------------


def test_live_response_webhook() -> None:
    admin_headers = _headers(CTX["admin_a_token"])
    analyst_headers = _headers(CTX["analyst_token"])
    high_id = CTX["high_incident_id"]
    playbook_id = CTX["custom_playbook_id"]
    webhook_url = "https://soar.product.test/actions"

    _apply_env(
        AUTH_ENABLED="true",
        AUTH_SECRET=AUTH_SECRET,
        RESPONSE_DRY_RUN="false",
        RESPONSE_WEBHOOK_URL=webhook_url,
    )
    try:
        settings = get_settings()
        assert settings.response_dry_run is False
        assert settings.response_webhook_url == webhook_url

        with patch(
            "app.services.playbooks.httpx.post", return_value=_FakeResponse()
        ) as mock_post:
            evaluate = client.post(
                "/api/v1/response-actions/evaluate",
                json={"incident_ids": [high_id]},
                headers=analyst_headers,
            )
            _assert_status(evaluate, 200, "evaluate for live action")
            created = evaluate.json()
            isolate = [
                item for item in created if item["action_type"] == "isolate_host"
            ]
            assert len(isolate) == 1, created
            action = isolate[0]
            assert action["status"] == "pending_approval", action
            assert action["target"] == "host-product-01", action

            approve = client.post(
                f"/api/v1/response-actions/{action['id']}/approve",
                headers=admin_headers,
            )
            _assert_status(approve, 200, "approve live isolate action")
            approved = approve.json()
            assert approved["status"] == "executed", approved
            assert approved["result"]["dry_run"] is False
            assert approved["result"]["http_status"] == 200
            assert approved["approved_by"] == CTX["admin_a_email"]
            assert mock_post.call_count == 1
            call = mock_post.call_args
            assert call.args[0] == webhook_url
            raw = call.kwargs["content"]
            headers = call.kwargs["headers"]
            assert headers["Content-Type"] == "application/json"
            expected_sig = "sha256=" + hmac.new(
                AUTH_SECRET.encode("utf-8"), raw, hashlib.sha256
            ).hexdigest()
            assert headers["X-CyberShield-Signature"] == expected_sig
            payload = json.loads(raw.decode("utf-8"))
            assert payload["action"] == "isolate_host"
            assert payload["target"] == "host-product-01"
            assert payload["incident"]["incident_id"] == high_id
            assert payload["approved_by"] == CTX["admin_a_email"]
            assert payload["actor"] == CTX["admin_a_email"]
            assert payload["parameters"] == {"host": "host-product-01"}
            assert payload["timestamp"]

        delete = client.delete(
            f"/api/v1/playbooks/{playbook_id}", headers=admin_headers
        )
        _assert_status(delete, 200, "delete custom playbook")
        names = {
            item["name"]
            for item in client.get("/api/v1/playbooks", headers=admin_headers).json()
        }
        assert CTX["custom_playbook_name"] not in names
    finally:
        _apply_env(RESPONSE_DRY_RUN="true", RESPONSE_WEBHOOK_URL="")
    print("PASS: test_live_response_webhook")


# ----------------------------------------------------------------------
# Workflow status, incident search, pagination, security headers
# ----------------------------------------------------------------------


def test_workflow_search_and_pagination() -> None:
    admin_a = _headers(CTX["admin_a_token"])
    admin_b = _headers(CTX["admin_b_token"])

    # Password policy is exposed so the signup form can show the real minimum.
    auth_status = client.get("/api/v1/auth/status")
    _assert_status(auth_status, 200, "auth status password policy")
    assert auth_status.json()["password_min_length"] == 8, auth_status.json()

    # Baseline browser-hardening headers are applied to API responses.
    assert auth_status.headers.get("x-content-type-options") == "nosniff"
    assert auth_status.headers.get("x-frame-options") == "SAMEORIGIN"

    # Workflow counters are tenant-scoped and read-only.
    workflow_a = client.get("/api/v1/workflow/status", headers=admin_a)
    _assert_status(workflow_a, 200, "workflow status A")
    status_a = workflow_a.json()
    events_a = client.get("/api/v1/events?limit=500", headers=admin_a).json()
    incidents_a = client.get("/api/v1/incidents?limit=500", headers=admin_a).json()
    pending_a = client.get(
        "/api/v1/response-actions?status=pending_approval", headers=admin_a
    ).json()
    assert status_a["events_total"] == len(events_a), status_a
    assert status_a["demo_loaded"] is True
    assert status_a["incidents_total"] == len(incidents_a), status_a
    assert status_a["incidents_open"] == sum(
        1 for item in incidents_a if item["status"] == "new"
    )
    assert status_a["incidents_reviewed"] == sum(
        1 for item in incidents_a if item["status"] != "new"
    )
    assert status_a["pending_approvals"] == len(pending_a), status_a
    assert status_a["playbooks_total"] >= 3
    assert status_a["alert_channels_total"] >= 1

    workflow_b = client.get("/api/v1/workflow/status", headers=admin_b)
    _assert_status(workflow_b, 200, "workflow status B")
    status_b = workflow_b.json()
    assert status_b["events_total"] == 1, status_b
    assert status_b["incidents_total"] == 0, status_b
    assert status_b["pending_approvals"] == 0, status_b
    assert status_b["alert_channels_total"] == 0, status_b

    # Unauthenticated and viewer access rules match the rest of the API.
    assert client.get("/api/v1/workflow/status").status_code == 401
    viewer_headers = _headers(CTX["viewer_token"])
    viewer_status = client.get("/api/v1/workflow/status", headers=viewer_headers)
    _assert_status(viewer_status, 200, "workflow status viewer")
    assert viewer_status.json()["events_total"] == status_a["events_total"]

    # Incident search matches title, account, rule id, and incident id.
    assert len(incidents_a) >= 2, incidents_a
    sample = next(
        item for item in incidents_a if item.get("account") == "product-alice"
    )
    for query_value, expected_id in (
        (sample["incident_id"], sample["incident_id"]),
        ("product-alice", sample["incident_id"]),
        (sample["rule_ids"][0], sample["incident_id"]),
        (sample["title"].split()[0], sample["incident_id"]),
    ):
        found = client.get(
            "/api/v1/incidents", params={"q": query_value}, headers=admin_a
        )
        _assert_status(found, 200, f"incident search {query_value}")
        found_ids = [item["incident_id"] for item in found.json()]
        assert expected_id in found_ids, (query_value, found_ids)

    no_match = client.get(
        "/api/v1/incidents", params={"q": "zzz-no-such-incident"}, headers=admin_a
    )
    _assert_status(no_match, 200, "incident search no match")
    assert no_match.json() == []
    assert (
        client.get(
            "/api/v1/incidents", params={"q": "product-alice"}, headers=admin_b
        ).json()
        == []
    )

    # Offset/limit pagination returns disjoint pages.
    first_page = client.get(
        "/api/v1/incidents", params={"limit": 1, "offset": 0}, headers=admin_a
    ).json()
    second_page = client.get(
        "/api/v1/incidents", params={"limit": 1, "offset": 1}, headers=admin_a
    ).json()
    assert len(first_page) == 1 and len(second_page) == 1
    assert first_page[0]["incident_id"] != second_page[0]["incident_id"]

    # Composite query indexes exist after migration.
    with engine.connect() as conn:
        indexes = {
            row[0]
            for row in conn.execute(
                text("SELECT name FROM sqlite_master WHERE type = 'index'")
            )
        }
    for name in (
        "ix_security_events_tenant_timestamp",
        "ix_incidents_tenant_status",
        "ix_response_actions_tenant_status",
        "ix_notification_deliveries_tenant_created",
    ):
        assert name in indexes, name
    print("PASS: test_workflow_search_and_pagination")


# ----------------------------------------------------------------------
# Upload formats and normalization edge cases
# ----------------------------------------------------------------------


def test_upload_formats_and_normalization() -> None:
    admin = _headers(CTX["admin_a_token"])

    # JSON with numeric id, Unix epoch milliseconds, and nested metadata.
    payload = [
        {
            "id": 900001,
            "time": 1766400000000,
            "event_type": "login_success",
            "username": "fmtuser",
            "source_ip": "198.51.100.90",
            "hostname": "ws-fmt",
            "metadata": {
                "geo": {"country": "NL", "city": "Amsterdam"},
                "bytes": 12,
            },
        }
    ]
    response = client.post(
        "/api/v1/events/upload",
        files={"file": ("export.json", json.dumps(payload).encode(), "application/json")},
        headers=admin,
    )
    _assert_status(response, 200, "json numeric id / epoch / nested metadata")
    body = response.json()
    assert body["accepted"] == 1, body
    events = client.get(
        "/api/v1/events", params={"username": "fmtuser"}, headers=admin
    ).json()
    assert len(events) == 1, events
    event = events[0]
    assert event["event_id"] == "900001", event
    assert event["timestamp"] == "2025-12-22T10:40:00Z", event
    assert event["metadata"]["geo.country"] == "NL", event
    assert event["metadata"]["geo.city"] == "Amsterdam", event
    assert event["metadata"]["bytes"] == 12, event

    # Sensitive nested metadata keys are still rejected.
    sensitive = [
        {
            "event_id": "fmt-sensitive-1",
            "timestamp": "2026-01-22T08:05:00Z",
            "event_type": "login_success",
            "username": "fmtuser",
            "source_ip": "198.51.100.90",
            "hostname": "ws-fmt",
            "metadata": {"auth": {"token": "must-not-store"}},
        }
    ]
    rejected = client.post(
        "/api/v1/events/upload",
        files={"file": ("sensitive.json", json.dumps(sensitive).encode(), "application/json")},
        headers=admin,
    )
    _assert_status(rejected, 200, "nested sensitive metadata")
    rejected_body = rejected.json()
    assert rejected_body["accepted"] == 0 and rejected_body["rejected"] == 1, rejected_body
    assert any("sensitive" in err["message"] for err in rejected_body["errors"]), rejected_body

    # JSONL (.jsonl) and JSON content in a .log file are both supported.
    jsonl = "\n".join(
        json.dumps(
            {
                "event_id": f"fmt-jsonl-{index}",
                "timestamp": f"2026-01-22T08:1{index}:00Z",
                "event_type": "login_failed",
                "username": "fmtuser",
                "source_ip": "198.51.100.90",
                "hostname": "ws-fmt",
            }
        )
        for index in range(2)
    )
    jsonl_response = client.post(
        "/api/v1/events/upload",
        files={"file": ("export.jsonl", jsonl.encode(), "application/x-ndjson")},
        headers=admin,
    )
    _assert_status(jsonl_response, 200, "jsonl upload")
    assert jsonl_response.json()["accepted"] == 2, jsonl_response.json()

    log_json = json.dumps(
        {
            "event_id": "fmt-log-1",
            "timestamp": "2026-01-22T08:20:00Z",
            "event_type": "login_failed",
            "username": "fmtuser",
            "source_ip": "198.51.100.90",
            "hostname": "ws-fmt",
        }
    )
    log_response = client.post(
        "/api/v1/events/upload",
        files={"file": ("collector.log", log_json.encode(), "text/plain")},
        headers=admin,
    )
    _assert_status(log_response, 200, "log file with JSON")
    assert log_response.json()["accepted"] == 1, log_response.json()

    # Empty / malformed uploads fail clearly instead of silently accepting 0 rows.
    header_only = client.post(
        "/api/v1/events/upload",
        files={
            "file": (
                "empty.csv",
                b"event_id,timestamp,event_type,username,source_ip,hostname\n",
                "text/csv",
            )
        },
        headers=admin,
    )
    assert header_only.status_code == 400, header_only.text
    empty_json = client.post(
        "/api/v1/events/upload",
        files={"file": ("empty.json", b"[]", "application/json")},
        headers=admin,
    )
    assert empty_json.status_code == 400, empty_json.text
    bad_jsonl = client.post(
        "/api/v1/events/upload",
        files={
            "file": (
                "broken.jsonl",
                b'{"event_id": "fmt-broken-1"}\nnot-json\n',
                "application/x-ndjson",
            )
        },
        headers=admin,
    )
    assert bad_jsonl.status_code == 400, bad_jsonl.text
    assert "line 2" in bad_jsonl.text, bad_jsonl.text
    print("PASS: test_upload_formats_and_normalization")


# ----------------------------------------------------------------------
# Configuration and hosted deployment artifacts
# ----------------------------------------------------------------------


def test_configuration_and_hosted_files() -> None:
    local = Settings(
        auth_enabled=False,
        auth_secret="local-dev-insecure-secret-change-me",
        response_dry_run=True,
        connector_sync_enabled=False,
        notifications_enabled=True,
        notification_min_severity="high",
        playbooks_enabled=True,
    )
    assert local.auth_enabled is False
    assert local.auth_secret_is_default is True
    assert local.response_dry_run is True
    assert local.connector_sync_enabled is False
    assert local.notifications_enabled is True

    hosted = Settings(
        auth_enabled=True,
        auth_secret="x" * 48,
        response_dry_run=True,
        connector_sync_enabled=True,
        public_base_url="https://soc.example.test",
    )
    assert hosted.auth_enabled is True
    assert hosted.auth_secret_is_default is False
    assert hosted.response_dry_run is True
    assert hosted.connector_sync_enabled is True
    assert hosted.public_base_url == "https://soc.example.test"

    try:
        Settings(notification_min_severity="critical")
    except ValidationError:
        pass
    else:
        raise AssertionError("invalid notification severity must be rejected")

    root = Path(__file__).resolve().parent
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    for token in (
        'AUTH_ENABLED: "true"',
        'RESPONSE_DRY_RUN: "true"',
        "AUTH_SECRET",
        "CONNECTOR_SYNC_ENABLED",
        "DATABASE_URL",
        "healthcheck:",
        "127.0.0.1:8000:8000",
    ):
        assert token in compose, f"docker-compose.yml missing {token!r}"

    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    for token in (
        "FROM node:",
        "FROM python:",
        "npm run build",
        "COPY --from=frontend /app/frontend/dist /app/frontend/dist",
        "uvicorn",
        "HEALTHCHECK",
        "USER cybershield",
    ):
        assert token in dockerfile, f"Dockerfile missing {token!r}"

    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")
    for token in (".env", "Mark-X/", "frontend/node_modules/", "test_*.py"):
        assert token in dockerignore, f".dockerignore missing {token!r}"

    env_example = (root / ".env.example").read_text(encoding="utf-8")
    for token in (
        "AUTH_ENABLED=false",
        "AUTH_SECRET=",
        "ALLOW_PUBLIC_SIGNUP=true",
        "CONNECTOR_SYNC_ENABLED=false",
        "RESPONSE_DRY_RUN=true",
        "NOTIFICATION_MIN_SEVERITY=",
        "PUBLIC_BASE_URL=",
    ):
        assert token in env_example, f".env.example missing {token!r}"

    deploy_readme = (root / "deploy" / "README.md").read_text(encoding="utf-8")
    for token in (
        "AUTH_ENABLED",
        "AUTH_SECRET",
        "RESPONSE_DRY_RUN",
        "ALLOW_PUBLIC_SIGNUP=false",
        "X-CyberShield-Signature",
        "/var/log/sysmon-export",
    ):
        assert token in deploy_readme, f"deploy/README.md missing {token!r}"
    assert "multi-tenant" in deploy_readme.lower()
    print("PASS: test_configuration_and_hosted_files")


# ----------------------------------------------------------------------
# Cleanup and runner
# ----------------------------------------------------------------------


def _cleanup() -> None:
    tenant_ids = [
        tenant_id
        for tenant_id in (CTX.get("tenant_a"), CTX.get("tenant_b"))
        if tenant_id
    ]
    try:
        if tenant_ids:
            with engine.begin() as conn:
                for tenant_id in tenant_ids:
                    params = {"tid": tenant_id}
                    conn.execute(
                        text(
                            "DELETE FROM incident_event_types WHERE incident_id IN "
                            "(SELECT incident_id FROM incidents WHERE tenant_id = :tid)"
                        ),
                        params,
                    )
                    for statement in (
                        "DELETE FROM incident_notes WHERE tenant_id = :tid",
                        "DELETE FROM findings WHERE tenant_id = :tid",
                        "DELETE FROM response_actions WHERE tenant_id = :tid",
                        "DELETE FROM playbooks WHERE tenant_id = :tid",
                        "DELETE FROM incidents WHERE tenant_id = :tid",
                        "DELETE FROM security_events WHERE tenant_id = :tid",
                        "DELETE FROM connectors WHERE tenant_id = :tid",
                        "DELETE FROM notification_deliveries WHERE tenant_id = :tid",
                        "DELETE FROM notification_channels WHERE tenant_id = :tid",
                        "DELETE FROM audit_logs WHERE tenant_id = :tid",
                        "DELETE FROM api_keys WHERE tenant_id = :tid",
                        "DELETE FROM users WHERE tenant_id = :tid",
                        "DELETE FROM tenants WHERE id = :tid",
                    ):
                        conn.execute(text(statement), params)
    finally:
        tmpdir = CTX.get("tmpdir")
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
        _restore_env()


def _run_all() -> None:
    try:
        test_local_mode_defaults()
        test_auth_registration_and_login()
        test_rbac_and_user_management()
        test_api_keys_and_audit_log()
        test_connectors()
        test_playbooks_and_alerts()
        test_tenant_isolation()
        test_live_response_webhook()
        test_workflow_search_and_pagination()
        test_upload_formats_and_normalization()
        test_configuration_and_hosted_files()
        print()
        print("=== ALL PRODUCT TESTS PASSED ===")
    finally:
        _cleanup()


if __name__ == "__main__":
    _run_all()
