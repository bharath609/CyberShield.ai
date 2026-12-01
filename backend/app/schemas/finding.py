"""Finding schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.time import to_aware_utc
from app.schemas.enums import Severity


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    rule_name: str
    severity: Severity
    explanation: str
    observed_count: int
    window_start: datetime
    window_end: datetime
    account: str | None = None
    source_ip: str | None = None
    evidence_event_ids: list[str] = Field(default_factory=list)
    risk_score: float
    created_at: datetime

    @model_validator(mode="after")
    def _to_utc(self) -> "FindingOut":
        self.window_start = to_aware_utc(self.window_start)
        self.window_end = to_aware_utc(self.window_end)
        self.created_at = to_aware_utc(self.created_at)
        return self
