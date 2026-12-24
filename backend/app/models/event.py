"""Normalized security event model."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Index, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.core.time import utcnow
from app.db.base import Base


class SecurityEvent(Base):
    """A single normalized security event.

    ``timestamp`` is stored as naive UTC (see ``app.core.time``).  Metadata is
    validated and sanitized before it reaches this model; credentials, tokens
    and other secrets are never accepted.
    """

    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_id", name="uq_security_events_tenant_event"),
        Index("ix_security_events_tenant_timestamp", "tenant_id", "timestamp"),
        Index("ix_security_events_tenant_type", "tenant_id", "event_type"),
        Index("ix_security_events_tenant_username", "tenant_id", "username"),
        Index("ix_security_events_tenant_source_ip", "tenant_id", "source_ip"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    event_id: Mapped[str] = mapped_column(String(64), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    username: Mapped[str] = mapped_column(String(64), index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    hostname: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str | None] = mapped_column(String(256), nullable=True)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSON, default=dict, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
