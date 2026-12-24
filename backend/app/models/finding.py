"""Detection finding model."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.time import utcnow
from app.db.base import Base


class Finding(Base):
    """A single rule hit with its evidence.

    ``finding_key`` is deterministic (rule + account + source + time bucket) so
    repeated analysis of the same events updates instead of duplicating rows.
    """

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_tenant_incident", "tenant_id", "incident_id"),
        Index("ix_findings_tenant_rule", "tenant_id", "rule_id"),
        Index("ix_findings_tenant_window", "tenant_id", "window_start"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", index=True)
    finding_key: Mapped[str] = mapped_column(String(200), unique=True, index=True)
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    rule_name: Mapped[str] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    explanation: Mapped[str] = mapped_column(Text)
    observed_count: Mapped[int] = mapped_column(Integer, default=0)
    window_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    window_end: Mapped[datetime] = mapped_column(DateTime)
    account: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    evidence_event_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    incident_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("incidents.incident_id", ondelete="SET NULL"), nullable=True, index=True
    )

    incident: Mapped["Incident"] = relationship(back_populates="findings")