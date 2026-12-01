"""AI explanation schemas and validation."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.enums import ExplanationMode


class AIExplanation(BaseModel):
    """Structured model output. Anything outside this shape is rejected."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=4000)
    evidence_used: list[str] = Field(default_factory=list, max_length=100)
    possible_explanations: list[str] = Field(min_length=1, max_length=10)
    uncertainty: str = Field(min_length=1, max_length=2000)
    recommended_checks: list[str] = Field(min_length=1, max_length=12)


class AIExplainResponse(BaseModel):
    mode: ExplanationMode
    explanation: AIExplanation
    warning: str
    provider: str | None = None
    model: str | None = None
    reason: str | None = Field(
        default=None,
        description="Why the deterministic fallback was used, if applicable",
    )
    generated_at: datetime
    evidence_event_ids: list[str] = Field(default_factory=list)
    evidence_truncated: bool = False


class AIStatus(BaseModel):
    configured: bool
    provider: str
    model: str
    detail: str
    base_url: str | None = None
    free_tier: str | None = None
