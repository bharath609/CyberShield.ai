"""Incident schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.time import to_aware_utc
from app.schemas.ai import AIExplainResponse
from app.schemas.enums import IncidentStatus, Severity
from app.schemas.event import SecurityEventOut
from app.schemas.finding import FindingOut


class IncidentNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    author: str
    note: str
    created_at: datetime

    @model_validator(mode="after")
    def _to_utc(self) -> "IncidentNoteOut":
        self.created_at = to_aware_utc(self.created_at)
        return self


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    incident_id: str
    title: str
    severity: Severity
    status: IncidentStatus
    first_seen: datetime
    last_seen: datetime
    account: str | None = None
    source_ip: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    finding_count: int
    risk_score: float
    event_types: list[str] = Field(default_factory=list)
    has_ai_explanation: bool = False
    created_at: datetime
    updated_at: datetime
    mitre_framework: str = "attack"
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[dict[str, str]] = Field(default_factory=list)

    @field_validator("event_types", mode="before")
    @classmethod
    def _flatten_event_types(cls, value: object) -> list[str]:
        """Accept ORM ``IncidentEventType`` rows as well as plain strings."""
        if value is None:
            return []
        result: list[str] = []
        for item in value:  # type: ignore[union-attr]
            result.append(getattr(item, "event_type", str(item)))
        return result

    @model_validator(mode="after")
    def _to_utc(self) -> "IncidentOut":
        self.first_seen = to_aware_utc(self.first_seen)
        self.last_seen = to_aware_utc(self.last_seen)
        self.created_at = to_aware_utc(self.created_at)
        self.updated_at = to_aware_utc(self.updated_at)
        self.has_ai_explanation = self.has_ai_explanation or False
        from app.rules.base import mitre_for_rules

        mapping = mitre_for_rules(self.rule_ids)
        self.mitre_framework = str(mapping["framework"])
        self.mitre_tactics = [str(item) for item in mapping["tactics"]]  # type: ignore[union-attr]
        self.mitre_techniques = [
            {"id": str(item.get("id", "")), "name": str(item.get("name", ""))}
            for item in mapping["techniques"]  # type: ignore[union-attr]
        ]
        return self


class IncidentDetail(IncidentOut):
    findings: list[FindingOut] = Field(default_factory=list)
    evidence_events: list[SecurityEventOut] = Field(default_factory=list)
    evidence_total: int = 0
    evidence_truncated: bool = False
    notes: list[IncidentNoteOut] = Field(default_factory=list)
    ai_explanation: AIExplainResponse | None = None


class IncidentUpdate(BaseModel):
    status: IncidentStatus | None = None
    note: str | None = Field(default=None, max_length=2000)
    author: str | None = Field(default=None, max_length=64)

    @field_validator("note")
    @classmethod
    def _clean_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def _at_least_one_change(self) -> "IncidentUpdate":
        if self.status is None and self.note is None:
            raise ValueError("provide at least one of 'status' or 'note'")
        return self
