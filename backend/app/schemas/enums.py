"""Shared enumerations used by schemas and the rule engine."""

from __future__ import annotations

from enum import Enum


class EventType(str, Enum):
    """Canonical event types accepted by the platform."""

    login_failed = "login_failed"
    login_success = "login_success"
    mfa_denied = "mfa_denied"
    mfa_approved = "mfa_approved"
    file_access = "file_access"
    privilege_change = "privilege_change"
    ai_prompt = "ai_prompt"
    ai_tool_call = "ai_tool_call"
    process_start = "process_start"
    other = "other"


class Severity(str, Enum):
    high = "high"
    medium = "medium"
    low = "low"


class IncidentStatus(str, Enum):
    new = "new"
    reviewing = "reviewing"
    resolved = "resolved"


class ExplanationMode(str, Enum):
    ai = "ai"
    deterministic = "deterministic"
    fallback = "fallback"
    unavailable = "unavailable"
