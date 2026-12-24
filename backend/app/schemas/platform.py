"""Schemas for authentication, tenancy, connectors, playbooks, and alerts."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.time import to_aware_utc


class UtcModel(BaseModel):
    @staticmethod
    def _aware(value: datetime | None) -> datetime | None:
        return to_aware_utc(value) if value is not None else None


# ----------------------------------------------------------------------
# Auth and users
# ----------------------------------------------------------------------


class AuthStatus(BaseModel):
    auth_required: bool
    signup_enabled: bool
    local_mode: bool
    app_version: str
    password_min_length: int = 8


class WorkflowStatus(BaseModel):
    """Tenant-scoped onboarding and pending-workflow counters for the UI."""

    events_total: int
    demo_loaded: bool
    incidents_total: int
    incidents_open: int
    incidents_reviewed: int
    pending_approvals: int
    playbooks_total: int
    playbooks_enabled: int
    connectors_total: int
    connectors_enabled: int
    alert_channels_total: int
    alert_channels_enabled: int
    ai_configured: bool
    last_ingested_at: datetime | None = None


class RegisterRequest(BaseModel):
    organization: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)
    name: str = Field(default="", max_length=120)

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" not in cleaned or " " in cleaned:
            raise ValueError("enter a valid email address")
        return cleaned


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        return value.strip().lower()


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    name: str
    role: str
    is_active: bool
    tenant_id: str
    created_at: datetime
    last_login_at: datetime | None = None

    @model_validator(mode="after")
    def _utc(self) -> "UserOut":
        self.created_at = to_aware_utc(self.created_at)
        if self.last_login_at is not None:
            self.last_login_at = to_aware_utc(self.last_login_at)
        return self


class TenantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    slug: str
    plan: str


class MeOut(BaseModel):
    auth_required: bool
    user: UserOut
    tenant: TenantOut


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut
    tenant: TenantOut


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)
    name: str = Field(default="", max_length=120)
    role: str = "analyst"

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" not in cleaned or " " in cleaned:
            raise ValueError("enter a valid email address")
        return cleaned

    @field_validator("role")
    @classmethod
    def _role(cls, value: str) -> str:
        if value not in {"admin", "analyst", "viewer"}:
            raise ValueError("role must be admin, analyst, or viewer")
        return value


class UserUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    role: str | None = None
    is_active: bool | None = None

    @field_validator("role")
    @classmethod
    def _role(cls, value: str | None) -> str | None:
        if value is not None and value not in {"admin", "analyst", "viewer"}:
            raise ValueError("role must be admin, analyst, or viewer")
        return value


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    role: str = "analyst"

    @field_validator("role")
    @classmethod
    def _role(cls, value: str) -> str:
        if value not in {"admin", "analyst", "viewer"}:
            raise ValueError("role must be admin, analyst, or viewer")
        return value


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    prefix: str
    role: str
    is_active: bool
    created_by: str
    created_at: datetime
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ApiKeyCreated(BaseModel):
    api_key: str
    record: ApiKeyOut


# ----------------------------------------------------------------------
# Connectors
# ----------------------------------------------------------------------


class ConnectorCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    source_type: str
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    sync_interval_seconds: int = Field(default=300, ge=30, le=86400)


class ConnectorUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    config: dict[str, Any] | None = None
    enabled: bool | None = None
    sync_interval_seconds: int | None = Field(default=None, ge=30, le=86400)


# ----------------------------------------------------------------------
# Playbooks and response actions
# ----------------------------------------------------------------------


class PlaybookAction(BaseModel):
    type: str = Field(min_length=1, max_length=40)
    params: dict[str, Any] = Field(default_factory=dict)


class PlaybookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=2000)
    rule_ids: list[str] = Field(default_factory=list)
    min_severity: str = "high"
    actions: list[PlaybookAction] = Field(min_length=1)
    requires_approval: bool = True
    enabled: bool = True

    @field_validator("min_severity")
    @classmethod
    def _severity(cls, value: str) -> str:
        if value not in {"low", "medium", "high"}:
            raise ValueError("min_severity must be low, medium, or high")
        return value


class PlaybookUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    rule_ids: list[str] | None = None
    min_severity: str | None = None
    actions: list[PlaybookAction] | None = None
    requires_approval: bool | None = None
    enabled: bool | None = None

    @field_validator("min_severity")
    @classmethod
    def _severity(cls, value: str | None) -> str | None:
        if value is not None and value not in {"low", "medium", "high"}:
            raise ValueError("min_severity must be low, medium, or high")
        return value


class ResponseActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    playbook_id: int | None = None
    playbook_name: str
    incident_id: str
    action_type: str
    target: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    status: str
    requested_by: str
    approved_by: str | None = None
    rejected_by: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    created_at: datetime
    approved_at: datetime | None = None
    executed_at: datetime | None = None


# ----------------------------------------------------------------------
# Notification channels
# ----------------------------------------------------------------------


class ChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    channel_type: str
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    min_severity: str = "high"

    @field_validator("channel_type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in {"email", "slack", "teams", "webhook"}:
            raise ValueError("channel_type must be email, slack, teams, or webhook")
        return value

    @field_validator("min_severity")
    @classmethod
    def _severity(cls, value: str) -> str:
        if value not in {"low", "medium", "high"}:
            raise ValueError("min_severity must be low, medium, or high")
        return value


class ChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    config: dict[str, Any] | None = None
    enabled: bool | None = None
    min_severity: str | None = None

    @field_validator("min_severity")
    @classmethod
    def _severity(cls, value: str | None) -> str | None:
        if value is not None and value not in {"low", "medium", "high"}:
            raise ValueError("min_severity must be low, medium, or high")
        return value


class DeliveryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    channel_id: int | None = None
    channel_name: str
    channel_type: str
    incident_id: str | None = None
    subject: str
    status: str
    detail: str | None = None
    created_at: datetime


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    actor: str
    action: str
    target: str | None = None
    detail: dict[str, Any] | None = None
    created_at: datetime
