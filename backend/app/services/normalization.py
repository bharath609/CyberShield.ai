"""Validation and normalization of untrusted event records.

Every record is validated field by field.  All problems for a row are collected
so the analyst sees them together, and messages are deliberately safe (no stack
traces, no echoed secret values).
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any, Mapping

from app.core.config import Settings, get_settings
from app.core.time import to_naive_utc
from app.schemas.common import RowError

EVENT_TYPES: tuple[str, ...] = (
    "login_failed",
    "login_success",
    "mfa_denied",
    "mfa_approved",
    "file_access",
    "privilege_change",
    "ai_prompt",
    "ai_tool_call",
    "process_start",
    "other",
)

EVENT_TYPE_ALIASES: dict[str, str] = {
    "failed_login": "login_failed",
    "login_failure": "login_failed",
    "auth_failure": "login_failed",
    "successful_login": "login_success",
    "login_successful": "login_success",
    "auth_success": "login_success",
    "mfa_failed": "mfa_denied",
    "mfa_rejected": "mfa_denied",
    "mfa_push_denied": "mfa_denied",
    "mfa_challenge_denied": "mfa_denied",
    "mfa_push": "mfa_denied",
    "mfa_success": "mfa_approved",
    "mfa_push_approved": "mfa_approved",
    "file_read": "file_access",
    "priv_change": "privilege_change",
    "privilege_escalation": "privilege_change",
    "process_created": "process_start",
    "llm_prompt": "ai_prompt",
    "prompt": "ai_prompt",
    "agent_prompt": "ai_prompt",
    "prompt_injection": "ai_prompt",
    "tool_call": "ai_tool_call",
    "llm_tool_call": "ai_tool_call",
    "agent_tool_call": "ai_tool_call",
}

# Field aliases let common SIEM / cloud-audit exports (CSV or JSON) be uploaded
# without renaming every column first.  Canonical field names always win.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "event_id": ("event_id", "id", "EventID", "eventID", "record_id"),
    "timestamp": ("timestamp", "time", "ts", "@timestamp", "eventTime", "event_time", "Timestamp"),
    "event_type": ("event_type", "event", "action", "activity", "type"),
    "username": (
        "username",
        "user",
        "account",
        "actor",
        "userPrincipalName",
        "user_name",
    ),
    "source_ip": (
        "source_ip",
        "src_ip",
        "ip",
        "client_ip",
        "ipAddress",
        "ip_address",
        "sourceIPAddress",
        "source_ip_address",
    ),
    "hostname": ("hostname", "host", "device", "workstation", "computer"),
    "resource": ("resource", "target", "object", "resourceName", "resource_name"),
    "status": ("status", "result", "outcome"),
    "metadata": ("metadata", "meta", "attributes"),
}

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]*$")
HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
STATUS_PATTERN = re.compile(r"^[A-Za-z0-9 _-]*$")
EVENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
METADATA_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
CONTROL_CHAR_PATTERN = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "session_id",
)

MIN_TIMESTAMP = datetime(2000, 1, 1)
MAX_TIMESTAMP = datetime(2100, 1, 1)
EPOCH_MIN_SECONDS = 946684800  # 2000-01-01T00:00:00Z
MAX_METADATA_DEPTH = 3
_NUMERIC_PATTERN = re.compile(r"^[+-]?\d+(?:\.\d+)?$")


@dataclass
class NormalizedEvent:
    """A validated event ready for persistence (timestamp is naive UTC)."""

    event_id: str
    timestamp: datetime
    event_type: str
    username: str
    source_ip: str
    hostname: str
    resource: str | None = None
    status: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class RowValidationError(Exception):
    """Raised when one or more fields of a record are invalid."""

    def __init__(self, errors: list[RowError]) -> None:
        super().__init__("row validation failed")
        self.errors = errors


class _Collector:
    """Accumulates field errors for a single row."""

    def __init__(self, row: int) -> None:
        self.row = row
        self.errors: list[RowError] = []

    def add(self, field_name: str | None, message: str) -> None:
        self.errors.append(RowError(row=self.row, field=field_name, message=message))

    def fail_if_any(self) -> None:
        if self.errors:
            raise RowValidationError(self.errors)


def _timestamp_from_epoch(value: float) -> datetime:
    """Convert Unix epoch seconds/ms/us/ns to an aware UTC datetime."""
    magnitude = abs(value)
    if magnitude >= 1e17:
        seconds = value / 1_000_000_000
    elif magnitude >= 1e14:
        seconds = value / 1_000_000
    elif magnitude >= 1e11:
        seconds = value / 1_000
    else:
        seconds = value
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError("timestamp is out of range") from exc


def parse_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp or Unix epoch value and return naive UTC.

    Naive ISO input is assumed to be UTC (documented).  A trailing ``Z`` and
    any numeric offset are supported.  Unix epochs are accepted as seconds,
    milliseconds, microseconds, or nanoseconds (numeric or numeric string),
    which covers most cloud/SIEM exports.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, bool):
        raise ValueError("timestamp must be an ISO-8601 string or Unix epoch number")
    elif isinstance(value, (int, float)):
        parsed = _timestamp_from_epoch(float(value))
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("timestamp is required")
        if _NUMERIC_PATTERN.fullmatch(raw) and float(raw) >= EPOCH_MIN_SECONDS:
            parsed = _timestamp_from_epoch(float(raw))
        else:
            if raw.endswith(("Z", "z")):
                raw = raw[:-1] + "+00:00"
            try:
                parsed = datetime.fromisoformat(raw)
            except ValueError as exc:
                raise ValueError(
                    "timestamp must be ISO-8601 (e.g. 2026-11-17T04:30:00Z) "
                    "or a Unix epoch value"
                ) from exc
    else:
        raise ValueError("timestamp must be an ISO-8601 string or Unix epoch number")

    naive = to_naive_utc(parsed)
    if not (MIN_TIMESTAMP <= naive <= MAX_TIMESTAMP):
        raise ValueError("timestamp must be between 2000-01-01 and 2100-01-01 (UTC)")
    return naive


def _clean_text(
    collector: _Collector,
    field_name: str,
    value: Any,
    *,
    max_length: int,
    required: bool = False,
    pattern: re.Pattern[str] | None = None,
    pattern_hint: str | None = None,
) -> str | None:
    if value is None:
        if required:
            collector.add(field_name, f"{field_name} is required")
        return None
    if not isinstance(value, str):
        collector.add(field_name, f"{field_name} must be a string")
        return None
    cleaned = value.strip()
    if not cleaned:
        if required:
            collector.add(field_name, f"{field_name} is required")
        return None
    if len(cleaned) > max_length:
        collector.add(field_name, f"{field_name} must be at most {max_length} characters")
        return None
    if CONTROL_CHAR_PATTERN.search(cleaned):
        collector.add(field_name, f"{field_name} contains control characters")
        return None
    if pattern is not None and not pattern.fullmatch(cleaned):
        collector.add(field_name, pattern_hint or f"{field_name} has an invalid format")
        return None
    return cleaned


def normalize_event_type(collector: _Collector, value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        collector.add("event_type", "event_type is required")
        return None
    candidate = value.strip().lower()
    candidate = EVENT_TYPE_ALIASES.get(candidate, candidate)
    if candidate not in EVENT_TYPES:
        collector.add(
            "event_type",
            "event_type must be one of: " + ", ".join(EVENT_TYPES),
        )
        return None
    return candidate


def normalize_source_ip(collector: _Collector, value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        collector.add("source_ip", "source_ip is required")
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        collector.add("source_ip", "source_ip must be a valid IPv4 or IPv6 address")
        return None


def _flatten_metadata(
    collector: _Collector,
    value: Mapping[str, Any],
    *,
    prefix: str = "",
    depth: int = 0,
) -> list[tuple[str, Any]]:
    """Flatten nested metadata objects into dotted keys with safety checks."""
    items: list[tuple[str, Any]] = []
    for raw_key, raw_value in value.items():
        key = str(raw_key).strip()
        full_key = f"{prefix}.{key}" if prefix else key
        if not METADATA_KEY_PATTERN.fullmatch(full_key):
            collector.add("metadata", f"metadata key '{full_key[:32]}' is not allowed")
            continue
        lowered = full_key.lower()
        if any(fragment in lowered for fragment in SENSITIVE_KEY_FRAGMENTS):
            collector.add(
                "metadata",
                f"metadata key '{full_key}' looks sensitive; credentials and tokens must not be uploaded",
            )
            continue
        if isinstance(raw_value, Mapping):
            if depth >= MAX_METADATA_DEPTH:
                collector.add(
                    "metadata",
                    f"metadata value for '{full_key}' is nested too deeply",
                )
                continue
            items.extend(
                _flatten_metadata(
                    collector,
                    raw_value,
                    prefix=full_key,
                    depth=depth + 1,
                )
            )
            continue
        items.append((full_key, raw_value))
    return items


def normalize_metadata(
    collector: _Collector,
    value: Any,
    settings: Settings,
) -> dict[str, Any]:
    """Validate metadata as scalar values; nested objects are flattened with dots."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            collector.add("metadata", "metadata must be a JSON object")
            return {}
    if not isinstance(value, Mapping):
        collector.add("metadata", "metadata must be a JSON object")
        return {}

    flattened = _flatten_metadata(collector, value)
    if len(flattened) > settings.max_metadata_keys:
        collector.add(
            "metadata", f"metadata must contain at most {settings.max_metadata_keys} keys"
        )
        return {}

    cleaned: dict[str, Any] = {}
    for key, raw_value in flattened:
        if isinstance(raw_value, (list, tuple, set)):
            collector.add("metadata", f"metadata value for '{key}' must be a scalar")
            continue
        if isinstance(raw_value, str):
            if len(raw_value) > settings.max_metadata_value_length:
                collector.add(
                    "metadata",
                    f"metadata value for '{key}' must be at most "
                    f"{settings.max_metadata_value_length} characters",
                )
                continue
            if CONTROL_CHAR_PATTERN.search(raw_value):
                collector.add("metadata", f"metadata value for '{key}' contains control characters")
                continue
        elif not isinstance(raw_value, (int, float, bool)) and raw_value is not None:
            collector.add("metadata", f"metadata value for '{key}' must be a scalar")
            continue
        cleaned[key] = raw_value

    if len(json.dumps(cleaned, default=str)) > 4096:
        collector.add("metadata", "metadata is too large (maximum 4096 characters)")
        return {}
    return cleaned


def normalize_event_id(collector: _Collector, value: Any) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return f"evt-{uuid.uuid4().hex[:12]}"
    if isinstance(value, bool):
        collector.add("event_id", "event_id must be a string or integer")
        return f"evt-{uuid.uuid4().hex[:12]}"
    if isinstance(value, int):
        value = str(value)
    elif isinstance(value, float) and value.is_integer():
        value = str(int(value))
    if not isinstance(value, str):
        collector.add("event_id", "event_id must be a string or integer")
        return f"evt-{uuid.uuid4().hex[:12]}"
    candidate = value.strip()
    if len(candidate) > 64:
        collector.add("event_id", "event_id must be at most 64 characters")
    elif not EVENT_ID_PATTERN.fullmatch(candidate):
        collector.add("event_id", "event_id may contain letters, digits, '.', '_', ':', '-'")
    return candidate


def _pick(raw: Mapping[str, Any], canonical: str) -> Any:
    """Return a canonical field or the first non-empty alias from FIELD_ALIASES."""
    value = raw.get(canonical)
    if value not in (None, ""):
        return value
    for alias in FIELD_ALIASES.get(canonical, ()):  # canonical is first alias
        candidate = raw.get(alias)
        if candidate not in (None, ""):
            return candidate
    return value


def normalize_record(
    raw: Mapping[str, Any],
    row: int,
    settings: Settings | None = None,
) -> NormalizedEvent:
    """Validate a raw record and return a :class:`NormalizedEvent`.

    Raises :class:`RowValidationError` containing every problem found.
    """
    settings = settings or get_settings()
    collector = _Collector(row)

    event_id = normalize_event_id(collector, _pick(raw, "event_id"))
    try:
        timestamp = parse_timestamp(_pick(raw, "timestamp"))
    except ValueError as exc:
        collector.add("timestamp", str(exc))
        timestamp = datetime(1970, 1, 1)
    event_type = normalize_event_type(collector, _pick(raw, "event_type"))
    username = _clean_text(
        collector,
        "username",
        _pick(raw, "username"),
        max_length=64,
        required=True,
        pattern=USERNAME_PATTERN,
        pattern_hint="username may contain letters, digits, '.', '_', '@', '-'",
    )
    source_ip = normalize_source_ip(collector, _pick(raw, "source_ip"))
    hostname = _clean_text(
        collector,
        "hostname",
        _pick(raw, "hostname"),
        max_length=64,
        required=True,
        pattern=HOSTNAME_PATTERN,
        pattern_hint="hostname may contain letters, digits, '.', '_', '-'",
    )
    resource = _clean_text(collector, "resource", _pick(raw, "resource"), max_length=256)
    status = _clean_text(
        collector,
        "status",
        _pick(raw, "status"),
        max_length=32,
        pattern=STATUS_PATTERN,
        pattern_hint="status may contain letters, digits, spaces, '_' and '-'",
    )
    metadata = normalize_metadata(collector, _pick(raw, "metadata"), settings)

    collector.fail_if_any()

    assert timestamp is not None and event_type and username and source_ip and hostname
    return NormalizedEvent(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        hostname=hostname,
        resource=resource,
        status=status,
        metadata=metadata,
    )


def utc_label(value: datetime) -> str:
    """Format a naive/aware datetime for human-readable explanations."""
    aware = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    return aware.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
