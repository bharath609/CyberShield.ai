"""Deterministic detection engine.

This module is the single source of truth for rule evaluation and for the
persistence of findings and incidents.  It deliberately contains **no** AI
calls: the same events and configuration always produce the same result.

Rules implemented
-----------------
AUTH-001  Repeated failed logins for one account from one source.
AUTH-002  One source attempting logins against many accounts.
AUTH-003  Successful login shortly after a failed-login burst.
AUTH-004  MFA fatigue: repeated denied MFA prompts, optionally followed by approval.
AUTH-005  Impossible travel: one account signs in from different countries quickly.
ACCESS-001 Privilege change outside the maintenance window.
ACCESS-002 Sensitive resource accessed by an account outside the allowlist.
ACCESS-003 Bulk sensitive resource collection in a short window.
AI-001    Repeated flagged prompt-injection attempts against an AI agent.
AI-002    AI agent tool call reaching a sensitive resource outside the allowlist.
"""

from __future__ import annotations

import hashlib
import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Callable, Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.time import floor_to_bucket
from app.models.event import SecurityEvent
from app.models.finding import Finding
from app.models.incident import Incident, IncidentEventType
from app.rules.base import (
    FLAGGED_AI_STATUSES,
    RULE_EVENT_TYPES,
    RULE_TITLES,
    SEVERITY_ORDER,
    RuleFinding,
    RulesConfig,
    find_bursts,
    find_multi_value_bursts,
    make_finding,
)
from app.schemas.common import DetectionSummary

logger = logging.getLogger(__name__)


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


def _group(events: Iterable[SecurityEvent], key: Callable[[SecurityEvent], object]) -> dict[object, list[SecurityEvent]]:
    groups: dict[object, list[SecurityEvent]] = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return {
        group_key: sorted(group, key=lambda event: (event.timestamp, event.event_id))
        for group_key, group in groups.items()
    }


def _span_label(events: Sequence[SecurityEvent]) -> str:
    first, last = events[0].timestamp, events[-1].timestamp
    seconds = int((last - first).total_seconds())
    return f"{first:%Y-%m-%d %H:%M:%SZ} to {last:%Y-%m-%d %H:%M:%SZ} ({seconds}s)"


def _in_maintenance_window(hour: int, start_hour: int, end_hour: int) -> bool:
    """Return True when ``hour`` falls inside the maintenance window.

    Supports windows that wrap around midnight (e.g. 22 -> 03).
    """
    if start_hour == end_hour:
        return False
    if start_hour < end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour


# ----------------------------------------------------------------------
# Rule evaluators (pure: events in, findings out)
# ----------------------------------------------------------------------


def detect_auth_001(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    findings: list[RuleFinding] = []
    failed = [event for event in events if event.event_type == "login_failed"]
    window = timedelta(minutes=cfg.auth_001_window_minutes)

    for (account, source_ip), group in _group(failed, lambda event: (event.username, event.source_ip)).items():
        for burst in find_bursts(group, cfg.auth_001_threshold, window):
            findings.append(
                make_finding(
                    rule_id="AUTH-001",
                    severity="high",
                    explanation=(
                        f"AUTH-001: {len(burst)} failed logins for account '{account}' "
                        f"from source '{source_ip}' in a {cfg.auth_001_window_minutes}-minute window "
                        f"({_span_label(burst)})."
                    ),
                    observed_count=len(burst),
                    window_start=burst[0].timestamp,
                    window_end=burst[-1].timestamp,
                    account=str(account),
                    source_ip=str(source_ip),
                    evidence_event_ids=[event.event_id for event in burst],
                )
            )
    return findings


def detect_auth_002(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    findings: list[RuleFinding] = []
    failed = [event for event in events if event.event_type == "login_failed"]
    window = timedelta(minutes=cfg.auth_002_window_minutes)

    for source_ip, group in _group(failed, lambda event: event.source_ip).items():
        bursts = find_multi_value_bursts(
            group,
            cfg.auth_002_account_threshold,
            window,
            value=lambda event: event.username,
        )
        for burst in bursts:
            accounts = {event.username for event in burst}
            findings.append(
                make_finding(
                    rule_id="AUTH-002",
                    severity="high",
                    explanation=(
                        f"AUTH-002: {len(accounts)} distinct accounts targeted from source "
                        f"'{source_ip}' in a {cfg.auth_002_window_minutes}-minute window "
                        f"({_span_label(burst)})."
                    ),
                    observed_count=len(accounts),
                    window_start=burst[0].timestamp,
                    window_end=burst[-1].timestamp,
                    account=None,
                    source_ip=str(source_ip),
                    evidence_event_ids=[event.event_id for event in burst],
                )
            )
    return findings


def detect_auth_003(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    findings: list[RuleFinding] = []
    failed = [event for event in events if event.event_type == "login_failed"]
    successes = [event for event in events if event.event_type == "login_success"]
    burst_window = timedelta(minutes=cfg.auth_003_window_minutes)
    lookahead = timedelta(minutes=cfg.auth_003_lookahead_minutes)

    for (account, source_ip), group in _group(failed, lambda event: (event.username, event.source_ip)).items():
        for burst in find_bursts(group, cfg.auth_003_failure_threshold, burst_window):
            last_failure = burst[-1].timestamp
            matches = [
                event
                for event in successes
                if event.username == account
                and event.source_ip == source_ip
                and last_failure < event.timestamp <= last_failure + lookahead
            ]
            if not matches:
                continue
            success = min(matches, key=lambda event: event.timestamp)
            findings.append(
                make_finding(
                    rule_id="AUTH-003",
                    severity="medium",
                    explanation=(
                        f"AUTH-003: successful login for account '{account}' from source "
                        f"'{source_ip}' at {success.timestamp:%Y-%m-%d %H:%M:%SZ}, within "
                        f"{cfg.auth_003_lookahead_minutes} minutes of a {len(burst)}-failure burst."
                    ),
                    observed_count=len(burst),
                    window_start=burst[0].timestamp,
                    window_end=success.timestamp,
                    account=str(account),
                    source_ip=str(source_ip),
                    evidence_event_ids=[event.event_id for event in burst] + [success.event_id],
                )
            )
    return findings


def detect_access_001(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    findings: list[RuleFinding] = []
    for event in events:
        if event.event_type != "privilege_change":
            continue
        if _in_maintenance_window(event.timestamp.hour, cfg.maintenance_start_hour, cfg.maintenance_end_hour):
            continue
        findings.append(
            make_finding(
                rule_id="ACCESS-001",
                severity="medium",
                explanation=(
                    f"ACCESS-001: privilege change for account '{event.username}' at "
                    f"{event.timestamp:%Y-%m-%d %H:%M:%SZ} outside the maintenance window "
                    f"({cfg.maintenance_start_hour:02d}:00-{cfg.maintenance_end_hour:02d}:00 UTC)."
                ),
                observed_count=1,
                window_start=event.timestamp,
                window_end=event.timestamp,
                account=event.username,
                source_ip=event.source_ip,
                evidence_event_ids=[event.event_id],
            )
        )
    return findings


def detect_access_002(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    findings: list[RuleFinding] = []
    sensitive = {resource.lower() for resource in cfg.sensitive_resources}
    allowlist = {
        resource.lower(): {account.lower() for account in accounts}
        for resource, accounts in (cfg.resource_allowlist or {}).items()
    }

    for event in events:
        if event.event_type != "file_access":
            continue
        resource = (event.resource or "").strip()
        if not resource or resource.lower() not in sensitive:
            continue
        if event.username.lower() in allowlist.get(resource.lower(), set()):
            continue
        findings.append(
            make_finding(
                rule_id="ACCESS-002",
                severity="high",
                explanation=(
                    f"ACCESS-002: account '{event.username}' accessed sensitive resource "
                    f"'{resource}' without being on its allowlist."
                ),
                observed_count=1,
                window_start=event.timestamp,
                window_end=event.timestamp,
                account=event.username,
                source_ip=event.source_ip,
                evidence_event_ids=[event.event_id],
            )
        )
    return findings


def _meta(event: SecurityEvent, *keys: str) -> str | None:
    """Return the first non-empty string metadata value for ``keys``."""
    metadata = event.event_metadata or {}
    for key in keys:
        value = metadata.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _geo_country(event: SecurityEvent) -> str | None:
    value = _meta(event, "geo_country", "country", "country_code", "location_country")
    return value.upper() if value else None


def detect_auth_004(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    """MFA fatigue / push bombing: many denied prompts, optionally followed by approval."""
    findings: list[RuleFinding] = []
    denied = [event for event in events if event.event_type == "mfa_denied"]
    approved = [event for event in events if event.event_type == "mfa_approved"]
    window = timedelta(minutes=cfg.auth_004_window_minutes)
    lookahead = timedelta(minutes=cfg.auth_004_approval_lookahead_minutes)

    for (account, source_ip), group in _group(
        denied, lambda event: (event.username, event.source_ip)
    ).items():
        for burst in find_bursts(group, cfg.auth_004_denied_threshold, window):
            last_denied = burst[-1].timestamp
            approvals = [
                event
                for event in approved
                if event.username == account
                and event.source_ip == source_ip
                and last_denied < event.timestamp <= last_denied + lookahead
            ]
            if approvals:
                success = min(approvals, key=lambda event: event.timestamp)
                findings.append(
                    make_finding(
                        rule_id="AUTH-004",
                        severity="high",
                        explanation=(
                            f"AUTH-004: MFA fatigue on account '{account}' from source "
                            f"'{source_ip}' — {len(burst)} denied MFA prompt(s) were followed "
                            f"by an approved prompt at {success.timestamp:%Y-%m-%d %H:%M:%SZ} "
                            f"within {cfg.auth_004_approval_lookahead_minutes} minutes."
                        ),
                        observed_count=len(burst) + 1,
                        window_start=burst[0].timestamp,
                        window_end=success.timestamp,
                        account=str(account),
                        source_ip=str(source_ip),
                        evidence_event_ids=[event.event_id for event in burst]
                        + [success.event_id],
                    )
                )
            else:
                findings.append(
                    make_finding(
                        rule_id="AUTH-004",
                        severity="medium",
                        explanation=(
                            f"AUTH-004: {len(burst)} denied MFA prompts for account "
                            f"'{account}' from source '{source_ip}' within a "
                            f"{cfg.auth_004_window_minutes}-minute window; no approval "
                            "observed in the lookahead period."
                        ),
                        observed_count=len(burst),
                        window_start=burst[0].timestamp,
                        window_end=burst[-1].timestamp,
                        account=str(account),
                        source_ip=str(source_ip),
                        evidence_event_ids=[event.event_id for event in burst],
                    )
                )
    return findings


def detect_auth_005(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    """Impossible travel: same account signs in from two countries within minutes."""
    findings: list[RuleFinding] = []
    successes = [
        event
        for event in events
        if event.event_type == "login_success" and _geo_country(event) is not None
    ]
    window = timedelta(minutes=cfg.auth_005_max_minutes)

    for account, group in _group(successes, lambda event: event.username).items():
        ordered = sorted(group, key=lambda event: (event.timestamp, event.event_id))
        for index, current in enumerate(ordered):
            current_country = _geo_country(current)
            prior = [
                event
                for event in ordered[:index]
                if event.timestamp >= current.timestamp - window
                and _geo_country(event) != current_country
            ]
            if not prior:
                continue
            previous = max(prior, key=lambda event: (event.timestamp, event.event_id))
            previous_country = _geo_country(previous)
            minutes = int((current.timestamp - previous.timestamp).total_seconds() // 60)
            findings.append(
                make_finding(
                    rule_id="AUTH-005",
                    severity="medium",
                    explanation=(
                        f"AUTH-005: account '{account}' signed in from {previous_country} "
                        f"({previous.source_ip}) and then {current_country} "
                        f"({current.source_ip}) within {minutes} minute(s), which is "
                        f"faster than plausible travel (limit {cfg.auth_005_max_minutes} min)."
                    ),
                    observed_count=2,
                    window_start=previous.timestamp,
                    window_end=current.timestamp,
                    account=str(account),
                    source_ip=current.source_ip,
                    evidence_event_ids=[previous.event_id, current.event_id],
                )
            )
    return findings


def detect_access_003(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    """Bulk sensitive collection: many sensitive reads by one account/host quickly."""
    findings: list[RuleFinding] = []
    sensitive = {resource.lower() for resource in cfg.sensitive_resources}
    ignored_statuses = {"failure", "failed", "denied", "blocked"}
    window = timedelta(minutes=cfg.access_003_window_minutes)
    accesses = [
        event
        for event in events
        if event.event_type == "file_access"
        and (event.resource or "").strip().lower() in sensitive
        and (event.status or "").strip().lower() not in ignored_statuses
    ]

    for (account, hostname), group in _group(
        accesses, lambda event: (event.username, event.hostname)
    ).items():
        for burst in find_bursts(group, cfg.access_003_threshold, window):
            resources = sorted({str(event.resource) for event in burst})
            findings.append(
                make_finding(
                    rule_id="ACCESS-003",
                    severity="high",
                    explanation=(
                        f"ACCESS-003: account '{account}' read {len(burst)} sensitive "
                        f"resource record(s) across {len(resources)} distinct resource(s) "
                        f"({', '.join(resources)}) from host '{hostname}' within a "
                        f"{cfg.access_003_window_minutes}-minute window, even if allowlisted."
                    ),
                    observed_count=len(burst),
                    window_start=burst[0].timestamp,
                    window_end=burst[-1].timestamp,
                    account=str(account),
                    source_ip=burst[0].source_ip,
                    evidence_event_ids=[event.event_id for event in burst],
                )
            )
    return findings


def detect_ai_001(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    """Prompt-injection attempts against an AI agent (flagged by the gateway)."""
    findings: list[RuleFinding] = []
    flagged = [
        event
        for event in events
        if event.event_type == "ai_prompt"
        and (event.status or "").strip().lower() in FLAGGED_AI_STATUSES
    ]
    window = timedelta(minutes=cfg.ai_001_window_minutes)

    for (account, source_ip), group in _group(
        flagged, lambda event: (event.username, event.source_ip)
    ).items():
        for burst in find_bursts(group, cfg.ai_001_threshold, window):
            findings.append(
                make_finding(
                    rule_id="AI-001",
                    severity="medium",
                    explanation=(
                        f"AI-001: {len(burst)} prompt-injection attempt(s) against an AI "
                        f"agent were flagged for account '{account}' from source "
                        f"'{source_ip}' within a {cfg.ai_001_window_minutes}-minute window."
                    ),
                    observed_count=len(burst),
                    window_start=burst[0].timestamp,
                    window_end=burst[-1].timestamp,
                    account=str(account),
                    source_ip=str(source_ip),
                    evidence_event_ids=[event.event_id for event in burst],
                )
            )
    return findings


def detect_ai_002(events: Sequence[SecurityEvent], cfg: RulesConfig) -> list[RuleFinding]:
    """AI agent tool call reaching a sensitive resource outside the allowlist."""
    findings: list[RuleFinding] = []
    sensitive = {resource.lower() for resource in cfg.sensitive_resources}
    allowlist = {
        resource.lower(): {account.lower() for account in accounts}
        for resource, accounts in (cfg.resource_allowlist or {}).items()
    }

    for event in events:
        if event.event_type != "ai_tool_call":
            continue
        resource = (event.resource or "").strip()
        if not resource or resource.lower() not in sensitive:
            continue
        if event.username.lower() in allowlist.get(resource.lower(), set()):
            continue
        findings.append(
            make_finding(
                rule_id="AI-002",
                severity="high",
                explanation=(
                    f"AI-002: AI agent tool call by account '{event.username}' from "
                    f"source '{event.source_ip}' (host '{event.hostname}') reached sensitive "
                    f"resource '{resource}' without being on its allowlist."
                ),
                observed_count=1,
                window_start=event.timestamp,
                window_end=event.timestamp,
                account=event.username,
                source_ip=event.source_ip,
                evidence_event_ids=[event.event_id],
            )
        )
    return findings


def detect_all(events: Sequence[SecurityEvent], settings: Settings) -> list[RuleFinding]:
    """Run every deterministic rule and return the combined findings."""
    cfg = RulesConfig.from_settings(settings)
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    findings: list[RuleFinding] = []
    findings.extend(detect_auth_001(ordered, cfg))
    findings.extend(detect_auth_002(ordered, cfg))
    findings.extend(detect_auth_003(ordered, cfg))
    findings.extend(detect_auth_004(ordered, cfg))
    findings.extend(detect_auth_005(ordered, cfg))
    findings.extend(detect_access_001(ordered, cfg))
    findings.extend(detect_access_002(ordered, cfg))
    findings.extend(detect_access_003(ordered, cfg))
    findings.extend(detect_ai_001(ordered, cfg))
    findings.extend(detect_ai_002(ordered, cfg))
    return findings


# ----------------------------------------------------------------------
# Persistence and correlation
# ----------------------------------------------------------------------


def _finding_key(
    finding: RuleFinding, window_minutes: int, tenant_id: str = "default"
) -> str:
    bucket = floor_to_bucket(finding.window_start, window_minutes).isoformat()
    key = f"{finding.rule_id}:{finding.account or 'N/A'}:{finding.source_ip or 'N/A'}:{bucket}"
    if tenant_id and tenant_id != "default":
        key = f"{tenant_id}:{key}"
    return key


def _incident_id(
    account: str | None,
    source_ip: str | None,
    window_start: datetime,
    window_minutes: int,
    tenant_id: str = "default",
) -> str:
    bucket = floor_to_bucket(window_start, window_minutes).isoformat()
    seed = f"{account}|{source_ip}|{bucket}"
    if tenant_id and tenant_id != "default":
        seed = f"{tenant_id}|{seed}"
    digest = hashlib.sha1(seed.encode("utf-8")).hexdigest()[:16]
    return f"inc-{digest}"


def _load_events(db: Session, tenant_id: str = "default") -> list[SecurityEvent]:
    stmt = select(SecurityEvent).where(SecurityEvent.tenant_id == tenant_id)
    return list(db.execute(stmt).scalars().all())


def run_detection(
    db: Session,
    settings: Settings | None = None,
    *,
    events: Sequence[SecurityEvent] | None = None,
    tenant_id: str = "default",
) -> DetectionSummary:
    """Evaluate all rules, upsert findings, and correlate incidents.

    The function is idempotent: running it twice over the same events updates
    the same rows instead of duplicating them. All reads and writes are scoped
    to ``tenant_id`` so organizations never see each other's data.
    """
    settings = settings or get_settings()
    cfg = RulesConfig.from_settings(settings)
    all_events = list(events) if events is not None else _load_events(db, tenant_id)
    rule_findings = detect_all(all_events, settings)

    rule_hits: dict[str, int] = defaultdict(int)
    current_keys: set[str] = set()
    persisted: list[Finding] = []
    created = updated = 0

    for rule_finding in rule_findings:
        key = _finding_key(rule_finding, cfg.correlation_window_minutes, tenant_id)
        current_keys.add(key)
        rule_hits[rule_finding.rule_id] += 1

        existing = db.execute(select(Finding).where(Finding.finding_key == key)).scalar_one_or_none()
        if existing is None:
            existing = Finding(
                tenant_id=tenant_id,
                finding_key=key,
                rule_id=rule_finding.rule_id,
                rule_name=rule_finding.rule_name,
                severity=rule_finding.severity,
                explanation=rule_finding.explanation,
                observed_count=rule_finding.observed_count,
                window_start=rule_finding.window_start,
                window_end=rule_finding.window_end,
                account=rule_finding.account,
                source_ip=rule_finding.source_ip,
                evidence_event_ids=rule_finding.evidence_event_ids,
                risk_score=rule_finding.risk_score,
            )
            db.add(existing)
            created += 1
        else:
            existing.rule_name = rule_finding.rule_name
            existing.severity = rule_finding.severity
            existing.explanation = rule_finding.explanation
            existing.observed_count = rule_finding.observed_count
            existing.window_start = rule_finding.window_start
            existing.window_end = rule_finding.window_end
            existing.account = rule_finding.account
            existing.source_ip = rule_finding.source_ip
            existing.evidence_event_ids = rule_finding.evidence_event_ids
            existing.risk_score = rule_finding.risk_score
            updated += 1
        persisted.append(existing)

    db.flush()

    # Remove findings that were not produced by the current event set.
    stale_findings = [
        finding
        for finding in db.execute(
            select(Finding).where(Finding.tenant_id == tenant_id)
        ).scalars().all()
        if finding.finding_key not in current_keys
    ]
    removed = len(stale_findings)
    for finding in stale_findings:
        db.delete(finding)
    db.flush()

    # ---- Correlate findings into incidents by account + source ----------
    groups: dict[tuple[str | None, str | None], list[Finding]] = defaultdict(list)
    for finding in persisted:
        groups[(finding.account, finding.source_ip)].append(finding)

    incident_ids: set[str] = set()
    incidents_created = incidents_updated = 0

    for (account, source_ip), group in groups.items():
        group.sort(key=lambda finding: (finding.window_start, finding.finding_key))
        lead = max(group, key=lambda finding: (SEVERITY_ORDER.get(finding.severity, 0), finding.risk_score))
        first_seen = min(finding.window_start for finding in group)
        last_seen = max(finding.window_end for finding in group)
        incident_id = _incident_id(
            account, source_ip, first_seen, cfg.correlation_window_minutes, tenant_id
        )
        incident_ids.add(incident_id)

        rule_ids = sorted({finding.rule_id for finding in group})
        title = f"{lead.rule_name} — {account or 'unknown account'} / {source_ip or 'unknown source'}"

        incident = db.execute(
            select(Incident).where(
                Incident.incident_id == incident_id, Incident.tenant_id == tenant_id
            )
        ).scalar_one_or_none()
        if incident is None:
            incident = Incident(
                tenant_id=tenant_id,
                incident_id=incident_id,
                title=title,
                severity=lead.severity,
                status="new",
                first_seen=first_seen,
                last_seen=last_seen,
                account=account,
                source_ip=source_ip,
                rule_ids=rule_ids,
                finding_count=len(group),
                risk_score=max(finding.risk_score for finding in group),
            )
            db.add(incident)
            incidents_created += 1
        else:
            incident.title = title
            incident.severity = lead.severity
            incident.first_seen = min(incident.first_seen, first_seen)
            incident.last_seen = max(incident.last_seen, last_seen)
            incident.account = account
            incident.source_ip = source_ip
            incident.rule_ids = sorted(set(incident.rule_ids or []) | set(rule_ids))
            incident.finding_count = len(group)
            incident.risk_score = max(finding.risk_score for finding in group)
            incidents_updated += 1

        db.flush()
        for finding in group:
            finding.incident_id = incident_id

        # Rebuild the denormalized event-type index for this incident.
        for row in list(incident.event_types or []):
            db.delete(row)
        db.flush()
        event_types: set[str] = set()
        for rule_id in rule_ids:
            event_types.update(RULE_EVENT_TYPES.get(rule_id, ()))
        for event_type in sorted(event_types):
            db.add(IncidentEventType(incident_id=incident_id, event_type=event_type))

    db.flush()

    # Delete incidents that no longer own any findings (e.g. after a re-load
    # with corrected data).  Notes cascade with the incident.
    stale_incidents = [
        incident
        for incident in db.execute(
            select(Incident).where(Incident.tenant_id == tenant_id)
        ).scalars().all()
        if incident.incident_id not in incident_ids
    ]
    for incident in stale_incidents:
        db.delete(incident)

    db.commit()

    return DetectionSummary(
        events_analyzed=len(all_events),
        findings_created=created,
        findings_updated=updated,
        findings_removed=removed,
        incidents_created=incidents_created,
        incidents_updated=incidents_updated,
        incidents_removed=len(stale_incidents),
        rule_hits=dict(sorted(rule_hits.items())),
    )
