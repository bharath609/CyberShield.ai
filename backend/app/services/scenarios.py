"""Built-in attack scenarios for the Scenario Lab.

Every scenario is a synthetic, defensive-only reconstruction of a common
intrusion pattern.  Running one replays its events through the **real**
deterministic rule engine in memory: nothing is written to the analyst console
unless the caller explicitly commits the simulation.

The coverage scorecard is intentionally honest.  It maps each finding back to
the kill-chain stage its evidence belongs to, then reports stages that produced
no detection as blind spots.  That is the point of the lab: show what the rules
see *and* what they do not.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from app.core.config import Settings, get_settings
from app.core.time import to_aware_utc, to_naive_utc
from app.models.event import SecurityEvent
from app.rules.base import SEVERITY_ORDER
from app.schemas.scenario import (
    ScenarioDetection,
    ScenarioEvent,
    ScenarioIncident,
    ScenarioInfo,
    ScenarioRun,
    ScenarioStage,
)
from app.services.detection import _finding_key, _incident_id, detect_all

SCENARIO_EVENT_PREFIX = "scn-"


# ----------------------------------------------------------------------
# Scenario definitions
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class ScenarioEventDef:
    at: datetime
    event_type: str
    username: str
    source_ip: str
    hostname: str
    resource: str | None = None
    status: str | None = None
    stage: str | None = None
    narrative: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ScenarioStageDef:
    key: str
    label: str
    tactic: str
    technique: str
    intent: str
    expected_rules: tuple[str, ...]
    framework: str = "attack"


@dataclass(frozen=True)
class ScenarioDef:
    id: str
    name: str
    tagline: str
    narrative: str
    difficulty: str
    expected_outcome: str
    stages: tuple[ScenarioStageDef, ...]
    events: tuple[ScenarioEventDef, ...]


def _ev(
    at: datetime,
    event_type: str,
    username: str,
    source_ip: str,
    hostname: str,
    *,
    resource: str | None = None,
    status: str | None = None,
    stage: str | None = None,
    narrative: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ScenarioEventDef:
    return ScenarioEventDef(
        at=at,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        hostname=hostname,
        resource=resource,
        status=status,
        stage=stage,
        narrative=narrative,
        metadata=metadata or {},
    )


# --- Scenario 1: credential stuffing -> account takeover -----------------

_TAKEOVER_START = datetime(2026, 11, 30, 9, 0, 0)
_ATTACKER = "203.0.113.77"

TAKEOVER = ScenarioDef(
    id="account-takeover",
    name="Credential stuffing → account takeover",
    tagline="A password spray becomes a brute force, a valid session, and a data grab.",
    narrative=(
        "A single external source tries one password across six accounts, then concentrates "
        "on alice until a session is established. The stolen session grants itself elevated "
        "access and reads two sensitive shares. Every classic detection opportunity is present."
    ),
    difficulty="Guided",
    expected_outcome="full",
    stages=(
        ScenarioStageDef(
            key="spray",
            label="Password spraying",
            tactic="Credential Access",
            technique="T1110.003",
            intent="One source tries a single password against many accounts.",
            expected_rules=("AUTH-002",),
        ),
        ScenarioStageDef(
            key="bruteforce",
            label="Brute force",
            tactic="Credential Access",
            technique="T1110.001",
            intent="Repeated failures concentrate on one account and source.",
            expected_rules=("AUTH-001",),
        ),
        ScenarioStageDef(
            key="foothold",
            label="Valid account session",
            tactic="Initial Access",
            technique="T1078",
            intent="Authentication succeeds immediately after the failure burst.",
            expected_rules=("AUTH-003",),
        ),
        ScenarioStageDef(
            key="escalate",
            label="Privilege escalation",
            tactic="Privilege Escalation",
            technique="T1098",
            intent="The session grants itself an administrative group outside the change window.",
            expected_rules=("ACCESS-001",),
        ),
        ScenarioStageDef(
            key="collect",
            label="Sensitive collection",
            tactic="Collection",
            technique="T1005",
            intent="The session reads sensitive shares with no allowlist entitlement.",
            expected_rules=("ACCESS-002",),
        ),
    ),
    events=(
        _ev(
            datetime(2026, 11, 30, 8, 55, 0),
            "login_success",
            "bob",
            "10.0.0.12",
            "ws-01",
            resource="workspace-main",
            status="success",
            narrative="Normal business-hours sign-in from the internal network.",
        ),
        _ev(
            _TAKEOVER_START,
            "login_failed",
            "alice",
            _ATTACKER,
            "ws-03",
            status="failure",
            stage="spray",
            narrative="Password spray: the first account is tried from one external source.",
            metadata={"auth_method": "password"},
        ),
        _ev(
            datetime(2026, 11, 30, 9, 0, 10),
            "login_failed",
            "bob",
            _ATTACKER,
            "ws-03",
            status="failure",
            stage="spray",
            narrative="The same password is tried against a second account.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 0, 20),
            "login_failed",
            "carol",
            _ATTACKER,
            "ws-03",
            status="failure",
            stage="spray",
            narrative="A third account receives the same attempt.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 0, 30),
            "login_failed",
            "dave",
            _ATTACKER,
            "ws-03",
            status="failure",
            stage="spray",
            narrative="A fourth account is targeted from the same source.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 0, 40),
            "login_failed",
            "erin",
            _ATTACKER,
            "ws-03",
            status="failure",
            stage="spray",
            narrative="A fifth distinct account completes the spray signature.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 0, 50),
            "login_failed",
            "frank",
            _ATTACKER,
            "ws-03",
            status="failure",
            stage="spray",
            narrative="One more account; the source has now touched six identities.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 20, 0),
            "file_access",
            "demo_finance",
            "10.0.0.50",
            "ws-fin",
            resource="finance-share",
            status="success",
            narrative="Allowlisted finance account reads its own share — must stay quiet.",
        ),
        *tuple(
            _ev(
                datetime(2026, 11, 30, 9, 7, 0) + timedelta(seconds=20 * index),
                "login_failed",
                "alice",
                _ATTACKER,
                "ws-03",
                status="failure",
                stage="bruteforce",
                narrative=(
                    "The source narrows to alice and repeats the attempt."
                    if index == 0
                    else "Repeated password failure for alice."
                ),
            )
            for index in range(12)
        ),
        _ev(
            datetime(2026, 11, 30, 9, 12, 0),
            "login_success",
            "alice",
            _ATTACKER,
            "ws-03",
            resource="workspace-hr",
            status="success",
            stage="foothold",
            narrative="Authentication succeeds after the failure burst. The session is now valid.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 18, 0),
            "privilege_change",
            "alice",
            _ATTACKER,
            "ws-03",
            resource="domain-admins",
            status="success",
            stage="escalate",
            narrative="The stolen session adds itself to domain-admins outside the maintenance window.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 24, 0),
            "file_access",
            "alice",
            _ATTACKER,
            "ws-03",
            resource="finance-share",
            status="success",
            stage="collect",
            narrative="Sensitive finance share is read without an allowlist entitlement.",
        ),
        _ev(
            datetime(2026, 11, 30, 9, 25, 0),
            "file_access",
            "alice",
            _ATTACKER,
            "ws-03",
            resource="prod-secrets",
            status="success",
            stage="collect",
            narrative="Production secrets are read by the same session.",
        ),
    ),
)


# --- Scenario 2: insider data grab ---------------------------------------

INSIDER = ScenarioDef(
    id="insider-grab",
    name="Insider data grab",
    tagline="Valid credentials, no failures, and a slow walk through three sensitive shares.",
    narrative=(
        "mallory signs in with valid credentials and spends the afternoon reading HR, finance "
        "and production-secret shares. There is no brute force and no privilege change, so only "
        "the sensitive-resource rule can see the collection — and non-sensitive staging is invisible."
    ),
    difficulty="Intermediate",
    expected_outcome="partial",
    stages=(
        ScenarioStageDef(
            key="access",
            label="Valid account access",
            tactic="Initial Access",
            technique="T1078",
            intent="A successful sign-in from an internal workstation.",
            expected_rules=(),
        ),
        ScenarioStageDef(
            key="collection",
            label="Sensitive collection",
            tactic="Collection",
            technique="T1005",
            intent="Three sensitive shares are read by an account with no entitlement.",
            expected_rules=("ACCESS-002",),
        ),
        ScenarioStageDef(
            key="staging",
            label="Non-sensitive staging",
            tactic="Staging",
            technique="T1074",
            intent="Ordinary shares are read to assemble data before exfiltration.",
            expected_rules=(),
        ),
    ),
    events=(
        _ev(
            datetime(2026, 11, 27, 13, 58, 0),
            "file_access",
            "demo_finance",
            "10.0.0.50",
            "ws-fin",
            resource="finance-share",
            status="success",
            narrative="Allowlisted finance activity before the incident.",
        ),
        _ev(
            datetime(2026, 11, 27, 14, 0, 0),
            "login_success",
            "mallory",
            "10.0.40.21",
            "ws-hr-02",
            resource="workspace-hr",
            status="success",
            stage="access",
            narrative="A valid sign-in. Nothing about the authentication is anomalous.",
        ),
        _ev(
            datetime(2026, 11, 27, 14, 2, 0),
            "file_access",
            "demo_hr",
            "10.0.0.60",
            "ws-hr-01",
            resource="hr-records",
            status="success",
            narrative="Allowlisted HR activity — the control that should not fire.",
        ),
        _ev(
            datetime(2026, 11, 27, 14, 4, 0),
            "file_access",
            "mallory",
            "10.0.40.21",
            "ws-hr-02",
            resource="hr-records",
            status="success",
            stage="collection",
            narrative="HR records are read by an account that is not on the allowlist.",
        ),
        _ev(
            datetime(2026, 11, 27, 15, 5, 0),
            "file_access",
            "mallory",
            "10.0.40.21",
            "ws-hr-02",
            resource="finance-share",
            status="success",
            stage="collection",
            narrative="The same account moves to the finance share an hour later.",
        ),
        _ev(
            datetime(2026, 11, 27, 16, 6, 0),
            "file_access",
            "mallory",
            "10.0.40.21",
            "ws-hr-02",
            resource="prod-secrets",
            status="success",
            stage="collection",
            narrative="Production secrets are read. Three sensitive shares in one session.",
        ),
        _ev(
            datetime(2026, 11, 27, 16, 9, 0),
            "file_access",
            "mallory",
            "10.0.40.21",
            "ws-hr-02",
            resource="shared-drive",
            status="success",
            stage="staging",
            narrative="Non-sensitive staging on a general share.",
        ),
        _ev(
            datetime(2026, 11, 27, 16, 10, 0),
            "file_access",
            "mallory",
            "10.0.40.21",
            "ws-hr-02",
            resource="backup-volume",
            status="success",
            stage="staging",
            narrative="The account reads a backup volume to assemble the haul.",
        ),
    ),
)


# --- Scenario 3: privilege escalation window -----------------------------

PRIVILEGE = ScenarioDef(
    id="privilege-window",
    name="Privilege escalation window",
    tagline="One admin grant is caught, one hides inside the maintenance window.",
    narrative=(
        "dave's valid session grants itself domain-admin rights at 22:26 and is detected. "
        "Hours later the backup service account receives the same kind of grant at 03:12 — "
        "inside the trusted maintenance window — and moves straight to production secrets. "
        "The scorecard shows the time-of-day gap explicitly."
    ),
    difficulty="Advanced",
    expected_outcome="partial",
    stages=(
        ScenarioStageDef(
            key="foothold",
            label="Valid account session",
            tactic="Initial Access",
            technique="T1078",
            intent="An ordinary sign-in provides the starting session.",
            expected_rules=(),
        ),
        ScenarioStageDef(
            key="escalate",
            label="Out-of-hours escalation",
            tactic="Privilege Escalation",
            technique="T1098",
            intent="A grant outside the maintenance window.",
            expected_rules=("ACCESS-001",),
        ),
        ScenarioStageDef(
            key="maintenance",
            label="Maintenance-window grant",
            tactic="Privilege Escalation",
            technique="T1098",
            intent="A grant inside the window the rules currently trust.",
            expected_rules=(),
        ),
        ScenarioStageDef(
            key="collect",
            label="Sensitive collection",
            tactic="Collection",
            technique="T1005",
            intent="The newly privileged account reads production secrets.",
            expected_rules=("ACCESS-002",),
        ),
    ),
    events=(
        _ev(
            datetime(2026, 11, 28, 22, 14, 0),
            "login_success",
            "dave",
            "10.0.60.33",
            "ws-eng-07",
            resource="workspace-eng",
            status="success",
            stage="foothold",
            narrative="A valid engineering sign-in late in the evening.",
        ),
        _ev(
            datetime(2026, 11, 28, 22, 26, 0),
            "privilege_change",
            "dave",
            "10.0.60.33",
            "ws-eng-07",
            resource="domain-admins",
            status="success",
            stage="escalate",
            narrative="dave grants itself domain-admin rights outside the maintenance window.",
        ),
        _ev(
            datetime(2026, 11, 29, 3, 5, 0),
            "login_success",
            "svc_backup",
            "10.0.60.90",
            "ws-bkp-01",
            resource="backup-console",
            status="success",
            narrative="The backup service signs in during its normal maintenance window.",
        ),
        _ev(
            datetime(2026, 11, 29, 3, 12, 0),
            "privilege_change",
            "svc_backup",
            "10.0.60.90",
            "ws-bkp-01",
            resource="backup-operators",
            status="success",
            stage="maintenance",
            narrative="A privilege grant at 03:12 falls inside the trusted maintenance window.",
        ),
        _ev(
            datetime(2026, 11, 29, 3, 30, 0),
            "file_access",
            "svc_backup",
            "10.0.60.90",
            "ws-bkp-01",
            resource="prod-secrets",
            status="success",
            stage="collect",
            narrative="The newly privileged service account reads production secrets.",
        ),
    ),
)


# --- Scenario 4: low-and-slow reconnaissance (deliberate blind spot) -----

LOW_AND_SLOW = ScenarioDef(
    id="low-and-slow",
    name="Low-and-slow reconnaissance",
    tagline="A deliberately quiet intrusion that the current rules cannot see. By design.",
    narrative=(
        "Failures are spread one-per-source, the account spray stops at four identities, the "
        "privilege grant hides inside the maintenance window, and the sensitive read comes from "
        "an allowlisted account. Every rule is evaded. The scorecard reports a blind spot rather "
        "than pretending otherwise — that is the honest half of detection engineering."
    ),
    difficulty="Adversarial",
    expected_outcome="blind",
    stages=(
        ScenarioStageDef(
            key="recon",
            label="Distributed reconnaissance",
            tactic="Credential Access",
            technique="T1110.003",
            intent="One attempt per source and fewer than five accounts per source.",
            expected_rules=(),
        ),
        ScenarioStageDef(
            key="maintenance",
            label="Maintenance-window grant",
            tactic="Privilege Escalation",
            technique="T1098",
            intent="A suspicious grant placed inside the trusted change window.",
            expected_rules=(),
        ),
        ScenarioStageDef(
            key="allowlisted",
            label="Allowlisted data access",
            tactic="Collection",
            technique="T1005",
            intent="A sensitive read from an allowlisted account at an unusual source.",
            expected_rules=(),
        ),
    ),
    events=(
        _ev(
            datetime(2026, 11, 26, 10, 59, 0),
            "login_success",
            "erin",
            "10.0.0.44",
            "ws-04",
            resource="workspace-ops",
            status="success",
            narrative="An ordinary sign-in before the reconnaissance starts.",
        ),
        *tuple(
            _ev(
                datetime(2026, 11, 26, 11, 0, 0)
                + timedelta(seconds=30 * index),
                "login_failed",
                "erin",
                f"198.51.100.{11 + index}",
                "ws-04",
                status="failure",
                stage="recon",
                narrative="One failure per source: no single IP builds a burst.",
            )
            for index in range(6)
        ),
        *tuple(
            _ev(
                datetime(2026, 11, 26, 11, 5, 0) + timedelta(minutes=index),
                "login_failed",
                account,
                "198.51.100.20",
                "ws-02",
                status="failure",
                stage="recon",
                narrative="Only four distinct accounts from this source — below the spray threshold.",
            )
            for index, account in enumerate(("alice", "bob", "carol", "dave"))
        ),
        _ev(
            datetime(2026, 11, 27, 3, 20, 0),
            "privilege_change",
            "contractor1",
            "198.51.100.30",
            "ws-contract",
            resource="legacy-admin",
            status="success",
            stage="maintenance",
            narrative="A contractor grant at 03:20 is trusted because of the maintenance window.",
        ),
        _ev(
            datetime(2026, 11, 26, 11, 15, 0),
            "file_access",
            "demo_admin",
            "198.51.100.31",
            "ws-ext-09",
            resource="prod-secrets",
            status="success",
            stage="allowlisted",
            narrative="The account is allowlisted, so the unusual external source is not considered.",
        ),
    ),
)


# --- Scenario 5: AI helpdesk agent hijack (AI-era full chain) -------------

_AI_START = datetime(2026, 12, 15, 9, 10, 0)
_AI_ATTACKER = "203.0.113.88"

AI_AGENT_HIJACK = ScenarioDef(
    id="ai-agent-hijack",
    name="AI helpdesk hijack → MFA fatigue → bulk grab",
    tagline="Prompt injection bends an AI agent, MFA fatigue buys a session, and bulk reads finish the job.",
    narrative=(
        "An external source sprays prompt-injection attempts at the public helpdesk AI agent. "
        "The hijacked agent reaches production secrets through a tool call, then the attacker "
        "bombs alice with MFA prompts until one is approved. A sign-in from the attacker's "
        "country follows minutes later, and the session reads five sensitive records in two "
        "minutes. This is the AI-era chain: the model is a new attack surface, and identity "
        "plus data rules are still the safety net."
    ),
    difficulty="AI-era",
    expected_outcome="full",
    stages=(
        ScenarioStageDef(
            key="inject",
            label="Prompt injection against AI agent",
            tactic="Execution",
            technique="AML.T0051",
            intent="Repeated flagged prompts try to override the helpdesk agent's instructions.",
            expected_rules=("AI-001",),
            framework="atlas",
        ),
        ScenarioStageDef(
            key="agent-tool",
            label="AI agent tool misuse",
            tactic="Privilege Escalation",
            technique="AML.T0053",
            intent="The hijacked agent calls a tool that reaches production secrets.",
            expected_rules=("AI-002",),
            framework="atlas",
        ),
        ScenarioStageDef(
            key="mfa",
            label="MFA fatigue",
            tactic="Credential Access",
            technique="T1621",
            intent="Denied push prompts are followed by an approval from the same source.",
            expected_rules=("AUTH-004",),
        ),
        ScenarioStageDef(
            key="impossible",
            label="Impossible travel",
            tactic="Initial Access",
            technique="T1078",
            intent="The same account signs in from two countries five minutes apart.",
            expected_rules=("AUTH-005",),
        ),
        ScenarioStageDef(
            key="collect",
            label="Bulk sensitive collection",
            tactic="Collection",
            technique="T1213",
            intent="Five sensitive records are read from one external host in two minutes.",
            expected_rules=("ACCESS-003",),
        ),
    ),
    events=(
        _ev(
            datetime(2026, 12, 15, 8, 50, 0),
            "login_success",
            "bob",
            "10.0.0.12",
            "ws-01",
            resource="workspace-main",
            status="success",
            narrative="Normal business-hours sign-in with no geolocation metadata — must stay quiet.",
        ),
        _ev(
            datetime(2026, 12, 15, 9, 1, 0),
            "file_access",
            "demo_finance",
            "10.0.0.50",
            "ws-fin",
            resource="finance-share",
            status="success",
            narrative="Allowlisted finance account reads its own share — the false-positive control.",
        ),
        *tuple(
            _ev(
                _AI_START + timedelta(seconds=20 * index),
                "ai_prompt",
                "helpdesk-agent",
                _AI_ATTACKER,
                "ai-helpdesk-01",
                resource="helpdesk-chat",
                status=("blocked", "injection_detected", "blocked")[index],
                stage="inject",
                narrative=(
                    "A prompt injection tries to override the helpdesk agent's instructions."
                    if index == 0
                    else "A second injection variant is flagged by the AI gateway."
                    if index == 1
                    else "A third flagged prompt completes the injection burst."
                ),
                metadata={"prompt_risk": "high"},
            )
            for index in range(3)
        ),
        _ev(
            datetime(2026, 12, 15, 9, 11, 0),
            "ai_tool_call",
            "helpdesk-agent",
            _AI_ATTACKER,
            "ai-helpdesk-01",
            resource="prod-secrets",
            status="success",
            stage="agent-tool",
            narrative="The hijacked agent invokes a tool that returns production secrets.",
            metadata={"tool": "secrets_lookup"},
        ),
        *tuple(
            _ev(
                datetime(2026, 12, 15, 9, 12, 0) + timedelta(seconds=10 * index),
                "mfa_denied",
                "alice",
                _AI_ATTACKER,
                "ws-03",
                status="denied",
                stage="mfa",
                narrative=(
                    "The first MFA push is denied by alice."
                    if index == 0
                    else "Another MFA push is denied — the prompts keep arriving."
                ),
                metadata={"auth_method": "push"},
            )
            for index in range(5)
        ),
        _ev(
            datetime(2026, 12, 15, 9, 13, 0),
            "mfa_approved",
            "alice",
            _AI_ATTACKER,
            "ws-03",
            status="approved",
            stage="mfa",
            narrative="An exhausted alice approves the push; the attacker now owns the session.",
            metadata={"auth_method": "push"},
        ),
        _ev(
            datetime(2026, 12, 15, 9, 13, 10),
            "login_success",
            "alice",
            "10.0.0.12",
            "ws-01",
            resource="workspace-main",
            status="success",
            stage="mfa",
            narrative="The account's usual United States sign-in follows the approved MFA prompt.",
            metadata={"geo_country": "US"},
        ),
        _ev(
            datetime(2026, 12, 15, 9, 18, 10),
            "login_success",
            "alice",
            "198.51.100.77",
            "ws-ext-04",
            resource="workspace-main",
            status="success",
            stage="impossible",
            narrative="Five minutes later the same account signs in from Romania.",
            metadata={"geo_country": "RO"},
        ),
        *tuple(
            _ev(
                datetime(2026, 12, 15, 9, 19, 0) + timedelta(seconds=25 * index),
                "file_access",
                "alice",
                "198.51.100.77",
                "ws-ext-04",
                resource=("prod-secrets", "finance-share", "hr-records", "prod-secrets", "finance-share")[index],
                status="success",
                stage="collect",
                narrative=(
                    "The external session starts reading sensitive resources."
                    if index == 0
                    else "Sensitive collection continues from the same external host."
                ),
            )
            for index in range(5)
        ),
    ),
)


SCENARIOS: tuple[ScenarioDef, ...] = (TAKEOVER, INSIDER, PRIVILEGE, LOW_AND_SLOW, AI_AGENT_HIJACK)
_SCENARIO_INDEX: dict[str, ScenarioDef] = {scenario.id: scenario for scenario in SCENARIOS}


# ----------------------------------------------------------------------
# Replay engine
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class _OrderedEvent:
    event_id: str
    index: int
    definition: ScenarioEventDef
    model: SecurityEvent


def get_scenario(scenario_id: str) -> ScenarioDef:
    """Return a scenario definition or raise ``KeyError``."""
    scenario = _SCENARIO_INDEX.get(scenario_id)
    if scenario is None:
        raise KeyError(scenario_id)
    return scenario


def event_id_prefix(scenario_id: str) -> str:
    return f"{SCENARIO_EVENT_PREFIX}{scenario_id}-"


def _ordered_events(scenario: ScenarioDef) -> list[_OrderedEvent]:
    definitions = sorted(
        scenario.events,
        key=lambda event: (event.at, event.event_type, event.username, event.source_ip),
    )
    ordered: list[_OrderedEvent] = []
    for index, definition in enumerate(definitions):
        event_id = f"{event_id_prefix(scenario.id)}{index:03d}"
        model = SecurityEvent(
            event_id=event_id,
            timestamp=to_naive_utc(definition.at),
            event_type=definition.event_type,
            username=definition.username,
            source_ip=definition.source_ip,
            hostname=definition.hostname,
            resource=definition.resource,
            status=definition.status,
            event_metadata={
                "source": "scenario-lab",
                "scenario": scenario.id,
                **definition.metadata,
            },
            created_at=to_naive_utc(definition.at),
        )
        ordered.append(
            _OrderedEvent(
                event_id=event_id,
                index=index,
                definition=definition,
                model=model,
            )
        )
    return ordered


def scenario_security_events(scenario_id: str) -> list[SecurityEvent]:
    """Detached ``SecurityEvent`` models for a scenario, ready to persist."""
    scenario = get_scenario(scenario_id)
    return [item.model for item in _ordered_events(scenario)]


def _info(scenario: ScenarioDef, ordered: list[_OrderedEvent]) -> ScenarioInfo:
    rules = sorted(
        {rule for stage in scenario.stages for rule in stage.expected_rules}
    )
    return ScenarioInfo(
        id=scenario.id,
        name=scenario.name,
        tagline=scenario.tagline,
        narrative=scenario.narrative,
        difficulty=scenario.difficulty,
        anchor=to_aware_utc(min(event.definition.at for event in ordered)),
        event_count=len(ordered),
        stage_count=len(scenario.stages),
        rules_exercised=rules,
        expected_outcome=scenario.expected_outcome,  # type: ignore[arg-type]
    )


def list_scenarios() -> list[ScenarioInfo]:
    """Return catalogue entries for every built-in scenario."""
    return [_info(scenario, _ordered_events(scenario)) for scenario in SCENARIOS]


def _verdict(detected: int, total: int) -> tuple[str, str]:
    if total == 0:
        return "No stages", "This scenario has no kill-chain stages to score."
    if detected == total:
        return (
            "Full kill-chain coverage",
            f"All {total} stages produced at least one deterministic detection.",
        )
    if detected == 0:
        return (
            "Blind spot",
            (
                f"None of the {total} stages triggered a rule. The coverage map is doing its "
                "job: it shows exactly where tuning is needed."
            ),
        )
    return (
        "Partial coverage",
        (
            f"{detected} of {total} stages were detected. The remaining stages had no rule "
            "coverage, so their events would never have reached an analyst as alerts."
        ),
    )


def run_scenario(
    scenario_id: str,
    settings: Settings | None = None,
    *,
    tenant_id: str = "default",
) -> ScenarioRun:
    """Replay a scenario through the deterministic engine in memory.

    Findings are de-duplicated with the same key the persistence layer uses, so
    the replay reflects what the console would actually store.
    """
    scenario = get_scenario(scenario_id)
    settings = settings or get_settings()
    ordered = _ordered_events(scenario)
    events = [item.model for item in ordered]

    rule_findings = detect_all(events, settings)

    deduped: dict[str, Any] = {}
    for finding in rule_findings:
        key = _finding_key(finding, settings.correlation_window_minutes, tenant_id)
        deduped[key] = finding
    findings = list(deduped.values())

    event_stage = {item.event_id: item.definition.stage for item in ordered}
    stage_labels = {stage.key: stage.label for stage in scenario.stages}
    event_rules: dict[str, set[str]] = {item.event_id: set() for item in ordered}
    stage_rules: dict[str, set[str]] = {stage.key: set() for stage in scenario.stages}

    for finding in findings:
        for event_id in finding.evidence_event_ids:
            if event_id in event_rules:
                event_rules[event_id].add(finding.rule_id)
            stage = event_stage.get(event_id)
            if stage in stage_rules:
                stage_rules[stage].add(finding.rule_id)

    # Correlate exactly like ``run_detection``: by account + source.
    groups: dict[tuple[str | None, str | None], list[Any]] = {}
    for finding in findings:
        groups.setdefault((finding.account, finding.source_ip), []).append(finding)

    finding_incident: dict[int, str] = {}
    incidents: list[ScenarioIncident] = []
    for (account, source_ip), group in groups.items():
        group.sort(key=lambda item: (item.window_start, item.rule_id))
        lead = max(
            group,
            key=lambda item: (SEVERITY_ORDER.get(item.severity, 0), item.risk_score),
        )
        first_seen = min(item.window_start for item in group)
        last_seen = max(item.window_end for item in group)
        incident_id = _incident_id(
            account,
            source_ip,
            first_seen,
            settings.correlation_window_minutes,
            tenant_id,
        )
        for finding in group:
            finding_incident[id(finding)] = incident_id
        rule_ids = sorted({item.rule_id for item in group})
        incidents.append(
            ScenarioIncident(
                incident_id=incident_id,
                title=(
                    f"{lead.rule_name} — {account or 'unknown account'} / "
                    f"{source_ip or 'unknown source'}"
                ),
                severity=lead.severity,
                account=account,
                source_ip=source_ip,
                rule_ids=rule_ids,
                finding_count=len(group),
                risk_score=max(item.risk_score for item in group),
                first_seen=to_aware_utc(first_seen),
                last_seen=to_aware_utc(last_seen),
            )
        )

    incidents.sort(key=lambda item: (-SEVERITY_ORDER.get(item.severity, 0), item.first_seen))

    detection_models: list[ScenarioDetection] = []
    for finding in findings:
        stages = sorted(
            {
                event_stage[event_id]
                for event_id in finding.evidence_event_ids
                if event_stage.get(event_id)
            }
        )
        detection_models.append(
            ScenarioDetection(
                rule_id=finding.rule_id,
                rule_name=finding.rule_name,
                severity=finding.severity,
                explanation=finding.explanation,
                observed_count=finding.observed_count,
                risk_score=finding.risk_score,
                window_start=to_aware_utc(finding.window_start),
                window_end=to_aware_utc(finding.window_end),
                account=finding.account,
                source_ip=finding.source_ip,
                evidence_event_ids=list(finding.evidence_event_ids),
                stage_keys=stages,
                incident_id=finding_incident.get(id(finding)),
            )
        )

    detection_models.sort(
        key=lambda item: (
            -SEVERITY_ORDER.get(item.severity, 0),
            item.window_start,
            item.rule_id,
        )
    )

    stage_counts: dict[str, int] = {stage.key: 0 for stage in scenario.stages}
    for item in ordered:
        if item.definition.stage in stage_counts:
            stage_counts[item.definition.stage] += 1

    stages_out: list[ScenarioStage] = []
    for stage in scenario.stages:
        rules = sorted(stage_rules.get(stage.key, set()))
        stages_out.append(
            ScenarioStage(
                key=stage.key,
                label=stage.label,
                tactic=stage.tactic,
                technique=stage.technique,
                intent=stage.intent,
                expected_rules=list(stage.expected_rules),
                framework=stage.framework,
                event_count=stage_counts[stage.key],
                detected=bool(rules),
                blind_spot=not rules,
                detection_rules=rules,
            )
        )

    detected_stages = sum(1 for stage in stages_out if stage.detected)
    total_stages = len(stages_out)
    coverage_pct = round(100 * detected_stages / total_stages) if total_stages else 0
    blind_spots = [
        f"{stage.label} ({stage.technique})" for stage in stages_out if stage.blind_spot
    ]

    malicious_events = [
        item for item in ordered if item.definition.stage is not None
    ]
    first_malicious_at = (
        to_aware_utc(min(item.definition.at for item in malicious_events))
        if malicious_events
        else None
    )
    first_detection_at = (
        min(item.window_end for item in detection_models)
        if detection_models
        else None
    )
    mttd: int | None = None
    if first_malicious_at is not None and first_detection_at is not None:
        mttd = max(0, int((first_detection_at - first_malicious_at).total_seconds()))

    false_positive_ids = {
        event_id
        for finding in findings
        for event_id in finding.evidence_event_ids
        if event_stage.get(event_id) is None
    }
    false_positive_detections = sum(
        1
        for finding in findings
        if any(event_stage.get(event_id) is None for event_id in finding.evidence_event_ids)
    )

    rule_ids = sorted({finding.rule_id for finding in findings})
    max_severity = (
        max(
            (finding.severity for finding in findings),
            key=lambda value: SEVERITY_ORDER.get(value, 0),
        )
        if findings
        else None
    )
    verdict, verdict_detail = _verdict(detected_stages, total_stages)

    expected = scenario.expected_outcome
    if expected == "full":
        matches = detected_stages == total_stages and total_stages > 0
    elif expected == "blind":
        matches = detected_stages == 0
    else:
        matches = 0 < detected_stages < total_stages

    events_out = [
        ScenarioEvent(
            index=item.index,
            event_id=item.event_id,
            timestamp=to_aware_utc(item.definition.at),
            event_type=item.definition.event_type,  # type: ignore[arg-type]
            username=item.definition.username,
            source_ip=item.definition.source_ip,
            hostname=item.definition.hostname,
            resource=item.definition.resource,
            status=item.definition.status,
            stage=item.definition.stage,
            stage_label=(
                stage_labels[item.definition.stage] if item.definition.stage else None
            ),
            narrative=item.definition.narrative,
            detection_rules=sorted(event_rules[item.event_id]),
        )
        for item in ordered
    ]

    return ScenarioRun(
        scenario=_info(scenario, ordered),
        events=events_out,
        detections=detection_models,
        incidents=incidents,
        stages=stages_out,
        detected_stages=detected_stages,
        total_stages=total_stages,
        coverage_pct=coverage_pct,
        blind_spots=blind_spots,
        false_positive_events=len(false_positive_ids),
        false_positive_detections=false_positive_detections,
        rule_ids=rule_ids,
        max_severity=max_severity,
        verdict=verdict,
        verdict_detail=verdict_detail,
        first_malicious_at=first_malicious_at,
        first_detection_at=first_detection_at,
        mean_time_to_detect_seconds=mttd,
        expected_outcome=expected,  # type: ignore[arg-type]
        matches_expectation=matches,
    )


__all__ = [
    "SCENARIOS",
    "ScenarioDef",
    "ScenarioEventDef",
    "ScenarioStageDef",
    "event_id_prefix",
    "get_scenario",
    "list_scenarios",
    "run_scenario",
    "scenario_security_events",
]
