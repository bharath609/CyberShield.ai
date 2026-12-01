"""Event schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.time import to_aware_utc
from app.schemas.enums import EventType


class SecurityEventBase(BaseModel):
    event_id: str | None = Field(default=None, max_length=64)
    timestamp: datetime
    event_type: EventType
    username: str = Field(min_length=1, max_length=64)
    source_ip: str = Field(min_length=2, max_length=45)
    hostname: str = Field(min_length=1, max_length=64)
    resource: str | None = Field(default=None, max_length=256)
    status: str | None = Field(default=None, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityEventCreate(SecurityEventBase):
    """Shape accepted by JSON upload endpoints (not the CSV path)."""


class SecurityEventOut(BaseModel):
    """Serialized event; timestamps are always aware UTC."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    timestamp: datetime
    event_type: EventType
    username: str
    source_ip: str
    hostname: str
    resource: str | None = None
    status: str | None = None
    event_metadata: dict[str, Any] = Field(
        default_factory=dict,
        serialization_alias="metadata",
        validation_alias="event_metadata",
    )
    created_at: datetime

    @model_validator(mode="after")
    def _to_utc(self) -> "SecurityEventOut":
        self.timestamp = to_aware_utc(self.timestamp)
        self.created_at = to_aware_utc(self.created_at)
        return self
