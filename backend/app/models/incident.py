"""Incident, incident note and incident event-type models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.time import utcnow
from app.db.base import Base

from app.models.finding import Finding
from app.schemas.enums import EventType


class Incident(Base):
    """A correlated group of findings for one account/source within a window."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_tenant_severity", "tenant_id", "severity"),
        Index("ix_incidents_tenant_status", "tenant_id", "status"),
        Index("ix_incidents_tenant_first_seen", "tenant_id", "first_seen"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    incident_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="new", index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    account: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    ai_explanation: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="incident",
        cascade="save-update, merge",
        passive_deletes=True,
    )
    notes: Mapped[list["IncidentNote"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentNote.created_at",
    )
    event_types: Mapped[list["IncidentEventType"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentNote(Base):
    """Append-only analyst note."""

    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("incidents.incident_id", ondelete="CASCADE"), index=True
    )
    author: Mapped[str] = mapped_column(String(64), default="analyst")
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    incident: Mapped["Incident"] = relationship(back_populates="notes")


class IncidentEventType(Base):
    """Denormalized event-type index so incidents can be filtered in SQL."""

    __tablename__ = "incident_event_types"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("incidents.incident_id", ondelete="CASCADE"), index=True
    )
    event_type: Mapped[str] = mapped_column(String(32), index=True)

    incident: Mapped["Incident"] = relationship(back_populates="event_types")