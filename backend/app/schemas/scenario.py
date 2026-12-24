"""Schemas for the Scenario Lab attack replay.

The Scenario Lab is a sandbox: scenarios are replayed through the real
deterministic rule engine in memory.  These models describe the replay, the
derived detections, and the coverage scorecard returned to the UI.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.schemas.enums import EventType, Severity

ExpectedOutcome = Literal["full", "partial", "blind"]


class ScenarioInfo(BaseModel):
    """Summary of one built-in scenario (no event payloads)."""

    id: str
    name: str
    tagline: str
    narrative: str
    difficulty: str
    anchor: datetime
    event_count: int = Field(ge=0)
    stage_count: int = Field(ge=0)
    rules_exercised: list[str]
    expected_outcome: ExpectedOutcome


class ScenarioStage(BaseModel):
    """One kill-chain stage with its actual detection coverage."""

    key: str
    label: str
    tactic: str
    technique: str
    intent: str
    expected_rules: list[str]
    framework: str = "attack"
    event_count: int = Field(ge=0)
    detected: bool
    blind_spot: bool
    detection_rules: list[str]


class ScenarioEvent(BaseModel):
    """One replayed event, annotated with stage and detection state."""

    index: int = Field(ge=0)
    event_id: str
    timestamp: datetime
    event_type: EventType
    username: str
    source_ip: str
    hostname: str
    resource: str | None = None
    status: str | None = None
    stage: str | None = None
    stage_label: str | None = None
    narrative: str | None = None
    detection_rules: list[str] = Field(default_factory=list)


class ScenarioDetection(BaseModel):
    """A deterministic finding produced by replaying the scenario."""

    rule_id: str
    rule_name: str
    severity: Severity
    explanation: str
    observed_count: int
    risk_score: float
    window_start: datetime
    window_end: datetime
    account: str | None = None
    source_ip: str | None = None
    evidence_event_ids: list[str]
    stage_keys: list[str]
    incident_id: str | None = None
    mitre_framework: str = "attack"
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[dict[str, str]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _mitre(self) -> "ScenarioDetection":
        from app.rules.base import mitre_for_rule

        mapping = mitre_for_rule(self.rule_id)
        self.mitre_framework = str(mapping["framework"])
        self.mitre_tactics = [str(item) for item in mapping["tactics"]]  # type: ignore[union-attr]
        self.mitre_techniques = [
            {"id": str(item.get("id", "")), "name": str(item.get("name", ""))}
            for item in mapping["techniques"]  # type: ignore[union-attr]
        ]
        return self


class ScenarioIncident(BaseModel):
    """The incident the console would correlate from the scenario findings."""

    incident_id: str
    title: str
    severity: Severity
    account: str | None = None
    source_ip: str | None = None
    rule_ids: list[str]
    finding_count: int = Field(ge=1)
    risk_score: float
    first_seen: datetime
    last_seen: datetime
    in_console: bool = False


class ScenarioRun(BaseModel):
    """Full replay plus the coverage/blind-spot scorecard."""

    scenario: ScenarioInfo
    events: list[ScenarioEvent]
    detections: list[ScenarioDetection]
    incidents: list[ScenarioIncident]
    stages: list[ScenarioStage]
    detected_stages: int = Field(ge=0)
    total_stages: int = Field(ge=0)
    coverage_pct: int = Field(ge=0, le=100)
    blind_spots: list[str]
    false_positive_events: int = Field(ge=0)
    false_positive_detections: int = Field(ge=0)
    rule_ids: list[str]
    max_severity: Severity | None = None
    verdict: str
    verdict_detail: str
    first_malicious_at: datetime | None = None
    first_detection_at: datetime | None = None
    mean_time_to_detect_seconds: int | None = None
    expected_outcome: ExpectedOutcome
    matches_expectation: bool
    committed: bool = False
    committed_event_count: int = Field(default=0, ge=0)


class ScenarioCommitResponse(BaseModel):
    """Result of promoting a sandbox replay into the live console."""

    scenario_id: str
    events_added: int = Field(ge=0)
    events_existing: int = Field(ge=0)
    incident_ids: list[str]


class ScenarioResetResponse(BaseModel):
    """Result of removing a committed simulation."""

    scenario_id: str
    events_removed: int = Field(ge=0)
