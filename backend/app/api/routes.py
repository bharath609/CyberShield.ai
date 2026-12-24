"""HTTP API for CyberShield AI.

The routes are intentionally thin: validation lives in
:mod:`app.services.normalization`, and all rule evaluation plus persistence
lives in :mod:`app.services.detection`.
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, UploadFile
from pydantic import ValidationError
from sqlalchemy import String, cast, delete, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.core.config import get_settings
from app.core.time import utcnow
from app.db.session import get_db
from app.models.event import SecurityEvent
from app.models.finding import Finding
from app.models.incident import Incident, IncidentNote
from app.rules.base import (
    RULE_EVENT_TYPES,
    RULE_INVESTIGATION_CHECKS,
    RULE_TITLES,
    SEVERITY_ORDER,
    mitre_for_rule,
    mitre_for_rules,
)
from app.schemas.ai import AIExplainResponse, AIExplanation, AIStatus
from app.schemas.common import (
    DemoLoadResponse,
    DetectionSummary,
    IngestResult,
    RowError,
)
from app.schemas.event import SecurityEventOut
from app.schemas.finding import FindingOut
from app.schemas.incident import IncidentDetail, IncidentNoteOut, IncidentOut, IncidentUpdate
from app.schemas.metrics import BucketCount, MetricsSummary, TrendPoint
from app.schemas.enums import IncidentStatus
from app.schemas.scenario import (
    ScenarioCommitResponse,
    ScenarioInfo,
    ScenarioResetResponse,
    ScenarioRun,
)
from app.services.ai import generate_explanation
from app.services.auth import AuthContext, get_auth_context, require_role
from app.services.detection import run_detection
from app.services.ingestion import ingest_rows
from app.services.playbooks import evaluate_playbooks
from app.services.scenarios import (
    event_id_prefix,
    get_scenario,
    list_scenarios,
    run_scenario,
    scenario_security_events,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["CyberShield AI"])

MAX_INCIDENT_EVIDENCE = 25


# ----------------------------------------------------------------------
# Ingestion helpers
# ----------------------------------------------------------------------


def _ingest_rows(
    db: Session,
    rows: list[dict[str, Any]],
    settings: Any,
    *,
    start_row: int = 2,
    tenant_id: str = "default",
) -> IngestResult:
    """Validate and persist raw rows for one tenant (shared connector path)."""
    return ingest_rows(
        db, rows, settings, tenant_id=tenant_id, start_row=start_row
    )


def _parse_json_lines(text: str) -> list[dict[str, Any]]:
    """Parse newline-delimited JSON objects (``.jsonl`` / ``.ndjson``)."""
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            record = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"invalid JSON on line {line_number}: {exc.msg}",
            ) from exc
        if not isinstance(record, dict):
            raise HTTPException(
                status_code=400,
                detail=f"JSON line {line_number} must be an object",
            )
        records.append(record)
    return records


def _parse_upload(
    filename: str, content_type: str, text: str
) -> tuple[list[dict[str, Any]], int]:
    """Parse an uploaded CSV/JSON/JSONL document into ``(records, start_row)``.

    The format is chosen from the filename, content type, and a light content
    sniff so files with unfamiliar extensions (for example ``.log`` or ``.txt``
    exports containing JSON) still ingest cleanly.  Newline-delimited JSON is
    supported for ``.jsonl`` / ``.ndjson`` files.
    """
    lowered_name = (filename or "").lower()
    lowered_type = (content_type or "").lower()
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        raise HTTPException(status_code=400, detail="uploaded file contains no data")

    is_jsonl_ext = lowered_name.endswith((".jsonl", ".ndjson"))
    is_json_type = "json" in lowered_type or "ndjson" in lowered_type
    is_json_ext = lowered_name.endswith(".json")
    looks_json = stripped.startswith(("{", "["))

    if is_jsonl_ext:
        records = _parse_json_lines(stripped)
        start_row = 1
    elif is_json_ext or is_json_type or looks_json:
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            # A .json file may actually contain newline-delimited objects.
            lines = [line for line in stripped.splitlines() if line.strip()]
            if len(lines) > 1 and all(line.lstrip().startswith("{") for line in lines):
                records = _parse_json_lines(stripped)
                start_row = 1
            else:
                raise HTTPException(
                    status_code=400, detail=f"invalid JSON: {exc.msg}"
                ) from exc
        else:
            records = payload if isinstance(payload, list) else [payload]
            if not all(isinstance(record, dict) for record in records):
                raise HTTPException(
                    status_code=400,
                    detail="JSON upload must be an object or a list of objects",
                )
            start_row = 1
    else:
        try:
            records = list(csv.DictReader(io.StringIO(text)))
        except csv.Error as exc:
            raise HTTPException(status_code=400, detail=f"invalid CSV: {exc}") from exc
        start_row = 2

    if not records:
        raise HTTPException(
            status_code=400,
            detail="uploaded file contains no event rows",
        )
    return records, start_row


# ----------------------------------------------------------------------
# Demo dataset
# ----------------------------------------------------------------------


@router.post(
    "/demo/load",
    response_model=DemoLoadResponse,
    summary="Load the bundled synthetic dataset and run detection",
)
async def demo_load(
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    settings = get_settings()
    dataset = Path(settings.demo_data_path)
    if not dataset.exists():
        raise HTTPException(status_code=404, detail=f"synthetic dataset not found at {dataset.name}")

    with dataset.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))

    if len(rows) > settings.upload_max_rows:
        raise HTTPException(
            status_code=413,
            detail=f"dataset exceeds the {settings.upload_max_rows}-row ingestion limit",
        )

    ingestion = _ingest_rows(db, rows, settings, start_row=2, tenant_id=ctx.tenant_id)
    detection = run_detection(db, settings, tenant_id=ctx.tenant_id)
    evaluate_playbooks(db, settings, ctx.tenant_id)
    return DemoLoadResponse(dataset=dataset.name, ingestion=ingestion, detection=detection)


# ----------------------------------------------------------------------
# Scenario Lab (attack replay)
# ----------------------------------------------------------------------


def _scenario_or_404(scenario_id: str) -> Any:
    try:
        return get_scenario(scenario_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Scenario not found") from exc


@router.get(
    "/scenarios",
    response_model=list[ScenarioInfo],
    summary="List built-in attack replay scenarios",
)
async def scenarios() -> Any:
    """Return the Scenario Lab catalogue.

    The catalogue is static and deterministic; there is no AI or network use.
    """
    return list_scenarios()


@router.get(
    "/scenarios/{scenario_id}/run",
    response_model=ScenarioRun,
    summary="Replay a scenario through the deterministic rule engine",
)
async def scenario_run(
    scenario_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    """Replay a scenario in the sandbox (no data is written).

    The response includes every event, the findings the real engine produces,
    the incident grouping the console would create, and a stage coverage /
    blind-spot scorecard.  Committed simulations are flagged so the UI can link
    to live incidents.
    """
    _scenario_or_404(scenario_id)
    result = run_scenario(scenario_id, get_settings(), tenant_id=ctx.tenant_id)

    prefix = f"{event_id_prefix(scenario_id)}%"
    committed_count = (
        db.execute(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.tenant_id == ctx.tenant_id,
                SecurityEvent.event_id.like(prefix),
            )
        ).scalar()
        or 0
    )
    result.committed = committed_count > 0
    result.committed_event_count = int(committed_count)

    if result.incidents:
        incident_ids = [incident.incident_id for incident in result.incidents]
        present = set(
            db.execute(
                select(Incident.incident_id).where(
                    Incident.incident_id.in_(incident_ids),
                    Incident.tenant_id == ctx.tenant_id,
                )
            )
            .scalars()
            .all()
        )
        for incident in result.incidents:
            incident.in_console = incident.incident_id in present

    return result


@router.post(
    "/scenarios/{scenario_id}/commit",
    response_model=ScenarioCommitResponse,
    summary="Send a scenario into the live console and run detection",
)
async def commit_scenario(
    scenario_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    """Persist the scenario's events, then correlate them like real telemetry.

    Event IDs are stable (``scn-<scenario>-NNN``), so repeating the call is safe
    and only adds missing rows.  Use the matching DELETE endpoint to remove the
    simulation and let detection clean up its findings and incidents.
    """
    _scenario_or_404(scenario_id)
    events = scenario_security_events(scenario_id)
    existing = set(
        db.execute(
            select(SecurityEvent.event_id).where(
                SecurityEvent.tenant_id == ctx.tenant_id,
                SecurityEvent.event_id.like(f"{event_id_prefix(scenario_id)}%"),
            )
        )
        .scalars()
        .all()
    )

    added = 0
    for event in events:
        if event.event_id in existing:
            continue
        event.tenant_id = ctx.tenant_id
        db.add(event)
        added += 1
    db.commit()

    settings = get_settings()
    run_detection(db, settings, tenant_id=ctx.tenant_id)

    replay = run_scenario(scenario_id, settings, tenant_id=ctx.tenant_id)
    incident_ids = [incident.incident_id for incident in replay.incidents]
    evaluate_playbooks(db, settings, ctx.tenant_id, incident_ids=incident_ids or None)
    live_ids: list[str] = []
    if incident_ids:
        live_ids = sorted(
            db.execute(
                select(Incident.incident_id).where(
                    Incident.incident_id.in_(incident_ids),
                    Incident.tenant_id == ctx.tenant_id,
                )
            )
            .scalars()
            .all()
        )

    return ScenarioCommitResponse(
        scenario_id=scenario_id,
        events_added=added,
        events_existing=len(events) - added,
        incident_ids=live_ids,
    )


@router.delete(
    "/scenarios/{scenario_id}/commit",
    response_model=ScenarioResetResponse,
    summary="Remove a committed scenario and clean up its findings",
)
async def reset_scenario(
    scenario_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    """Delete the scenario's events and re-run detection.

    Detection automatically removes findings and incidents that no longer have
    evidence, so the console returns to its previous state.
    """
    _scenario_or_404(scenario_id)

    result = db.execute(
        delete(SecurityEvent).where(
            SecurityEvent.tenant_id == ctx.tenant_id,
            SecurityEvent.event_id.like(f"{event_id_prefix(scenario_id)}%"),
        )
    )
    removed = max(0, int(result.rowcount or 0))
    db.commit()

    settings = get_settings()
    run_detection(db, settings, tenant_id=ctx.tenant_id)
    evaluate_playbooks(db, settings, ctx.tenant_id)
    return ScenarioResetResponse(scenario_id=scenario_id, events_removed=removed)


# ----------------------------------------------------------------------
# Events
# ----------------------------------------------------------------------


@router.get("/events", response_model=list[SecurityEventOut], summary="List/filter security events")
async def list_events(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
    username: str | None = Query(default=None, description="Filter by username"),
    event_type: str | None = Query(default=None, description="Filter by event type"),
    source_ip: str | None = Query(default=None, description="Filter by source IP"),
    start: datetime | None = Query(default=None, description="Start of time range (UTC)"),
    end: datetime | None = Query(default=None, description="End of time range (UTC)"),
    limit: int = Query(default=100, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> Any:
    stmt = select(SecurityEvent).where(SecurityEvent.tenant_id == ctx.tenant_id)
    if username:
        stmt = stmt.where(SecurityEvent.username.ilike(f"%{username}%"))
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if source_ip:
        stmt = stmt.where(SecurityEvent.source_ip == source_ip)
    if start is not None:
        stmt = stmt.where(SecurityEvent.timestamp >= start)
    if end is not None:
        stmt = stmt.where(SecurityEvent.timestamp <= end)
    stmt = stmt.order_by(SecurityEvent.timestamp.desc()).limit(limit).offset(offset)
    return list(db.execute(stmt).scalars().all())


@router.post(
    "/events",
    response_model=IngestResult,
    summary="Ingest security events as JSON",
)
async def ingest_events(
    payload: Any = Body(..., description="An event object or a list of event objects"),
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    """Ingest one event object or a list of event objects.

    Rows are validated individually, exactly like an uploaded file. Existing
    ``event_id`` values are reported as duplicates, and detection runs after the
    commit so new findings and incidents appear immediately.
    """
    settings = get_settings()

    if isinstance(payload, dict):
        rows = [payload]
    elif isinstance(payload, list):
        rows = payload
    else:
        raise HTTPException(
            status_code=400,
            detail="payload must be an event object or a list of event objects",
        )

    if not rows:
        raise HTTPException(status_code=400, detail="payload contains no events")
    if len(rows) > settings.upload_max_rows:
        raise HTTPException(
            status_code=413,
            detail=f"payload exceeds the {settings.upload_max_rows}-row ingestion limit",
        )
    if not all(isinstance(row, dict) for row in rows):
        raise HTTPException(
            status_code=400,
            detail="every item in the payload must be an event object",
        )

    ingestion = _ingest_rows(db, rows, settings, start_row=1, tenant_id=ctx.tenant_id)
    run_detection(db, settings, tenant_id=ctx.tenant_id)
    evaluate_playbooks(db, settings, ctx.tenant_id)
    return ingestion


@router.post(
    "/events/upload",
    response_model=IngestResult,
    summary="Upload a CSV or JSON file of security events",
)
async def upload_events(
    file: UploadFile = File(..., description="CSV or JSON event file"),
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    settings = get_settings()
    raw = await file.read()

    if not raw:
        raise HTTPException(status_code=400, detail="uploaded file is empty")
    if len(raw) > settings.upload_max_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"file exceeds the {settings.upload_max_bytes}-byte upload limit",
        )

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="file must be UTF-8 encoded") from exc

    rows, start_row = _parse_upload(file.filename or "", file.content_type or "", text)
    if len(rows) > settings.upload_max_rows:
        raise HTTPException(
            status_code=413,
            detail=f"file exceeds the {settings.upload_max_rows}-row ingestion limit",
        )

    ingestion = _ingest_rows(db, rows, settings, start_row=start_row, tenant_id=ctx.tenant_id)
    run_detection(db, settings, tenant_id=ctx.tenant_id)
    evaluate_playbooks(db, settings, ctx.tenant_id)
    return ingestion


# ----------------------------------------------------------------------
# Metrics
# ----------------------------------------------------------------------


@router.get("/metrics/summary", response_model=MetricsSummary, summary="Dashboard metrics summary")
async def metrics_summary(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
    start: datetime | None = Query(default=None, description="Start of time range (UTC)"),
    end: datetime | None = Query(default=None, description="End of time range (UTC)"),
) -> Any:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    end = end or now
    tenant_id = ctx.tenant_id
    if start is None:
        # With no explicit range, summarize everything on record for this
        # tenant. This keeps the API and bundled synthetic dataset useful long
        # after ingestion.
        earliest = db.execute(
            select(func.min(SecurityEvent.timestamp)).where(
                SecurityEvent.tenant_id == tenant_id
            )
        ).scalar()
        start = (
            earliest.replace(tzinfo=timezone.utc)
            if earliest is not None
            else now - timedelta(days=30)
        )

    total_events = (
        db.execute(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.tenant_id == tenant_id)
        ).scalar()
        or 0
    )
    events_in_range = (
        db.execute(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.tenant_id == tenant_id,
                SecurityEvent.timestamp >= start,
                SecurityEvent.timestamp <= end,
            )
        ).scalar()
        or 0
    )

    incident_filter = (
        Incident.tenant_id == tenant_id,
        Incident.first_seen <= end,
        Incident.last_seen >= start,
    )
    incidents_in_range = (
        db.execute(select(func.count(Incident.id)).where(*incident_filter)).scalar() or 0
    )
    open_incidents = (
        db.execute(
            select(func.count(Incident.id)).where(
                Incident.tenant_id == tenant_id,
                Incident.status == IncidentStatus.new.value,
            )
        ).scalar()
        or 0
    )
    high_severity = (
        db.execute(
            select(func.count(Incident.id)).where(Incident.severity == "high", *incident_filter)
        ).scalar()
        or 0
    )

    severity_rows = db.execute(
        select(Incident.severity, func.count(Incident.id)).where(*incident_filter).group_by(Incident.severity)
    ).all()
    status_rows = db.execute(
        select(Incident.status, func.count(Incident.id)).where(*incident_filter).group_by(Incident.status)
    ).all()
    event_type_rows = db.execute(
        select(SecurityEvent.event_type, func.count(SecurityEvent.id))
        .where(
            SecurityEvent.tenant_id == tenant_id,
            SecurityEvent.timestamp >= start,
            SecurityEvent.timestamp <= end,
        )
        .group_by(SecurityEvent.event_type)
    ).all()

    day_bucket = func.strftime("%Y-%m-%d", SecurityEvent.timestamp)
    trend_rows = db.execute(
        select(day_bucket, func.count(SecurityEvent.id))
        .where(
            SecurityEvent.tenant_id == tenant_id,
            SecurityEvent.timestamp >= start,
            SecurityEvent.timestamp <= end,
        )
        .group_by(day_bucket)
        .order_by(day_bucket)
    ).all()
    incident_day = func.strftime("%Y-%m-%d", Incident.first_seen)
    incident_trend_rows = db.execute(
        select(incident_day, func.count(Incident.id))
        .where(*incident_filter)
        .group_by(incident_day)
    ).all()
    incidents_by_day = {row[0]: row[1] or 0 for row in incident_trend_rows}

    ip_rows = db.execute(
        select(SecurityEvent.source_ip, func.count(SecurityEvent.id))
        .where(
            SecurityEvent.tenant_id == tenant_id,
            SecurityEvent.timestamp >= start,
            SecurityEvent.timestamp <= end,
        )
        .group_by(SecurityEvent.source_ip)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(10)
    ).all()

    last_ingested_at = db.execute(
        select(func.max(SecurityEvent.created_at)).where(
            SecurityEvent.tenant_id == tenant_id
        )
    ).scalar()

    return MetricsSummary(
        range_start=start,
        range_end=end,
        bucket="day",
        total_events=total_events,
        events_in_range=events_in_range,
        incidents_in_range=incidents_in_range,
        open_incidents=open_incidents,
        high_severity_incidents=high_severity,
        severity_distribution=[BucketCount(label=row[0] or "low", count=row[1] or 0) for row in severity_rows],
        status_distribution=[BucketCount(label=row[0] or "new", count=row[1] or 0) for row in status_rows],
        event_type_distribution=[BucketCount(label=row[0] or "other", count=row[1] or 0) for row in event_type_rows],
        top_source_ips=[BucketCount(label=row[0] or "unknown", count=row[1] or 0) for row in ip_rows],
        trend=[
            TrendPoint(
                bucket_start=datetime.strptime(row[0], "%Y-%m-%d").replace(tzinfo=timezone.utc),
                events=row[1] or 0,
                incidents=incidents_by_day.get(row[0], 0),
            )
            for row in trend_rows
        ],
        ai_configured=settings.ai_is_configured,
        demo_loaded=total_events > 0,
        last_ingested_at=last_ingested_at,
    )


# ----------------------------------------------------------------------
# Incidents
# ----------------------------------------------------------------------


@router.get("/incidents", response_model=list[IncidentOut], summary="List incidents with basic filters")
async def list_incidents(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
    severity: str | None = Query(default=None, description="Filter by severity"),
    status: str | None = Query(default=None, description="Filter by status"),
    q: str | None = Query(
        default=None,
        max_length=120,
        description="Search title, account, source IP, incident ID, or rule ID",
    ),
    start: datetime | None = Query(default=None, description="First seen from (UTC)"),
    end: datetime | None = Query(default=None, description="Last seen until (UTC)"),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Any:
    stmt = select(Incident).options(selectinload(Incident.event_types)).where(
        Incident.tenant_id == ctx.tenant_id
    )
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    if q and q.strip():
        term = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Incident.title.ilike(term),
                Incident.account.ilike(term),
                Incident.source_ip.ilike(term),
                Incident.incident_id.ilike(term),
                cast(Incident.rule_ids, String).ilike(term),
            )
        )
    if start is not None:
        stmt = stmt.where(Incident.first_seen >= start)
    if end is not None:
        stmt = stmt.where(Incident.last_seen <= end)
    stmt = stmt.order_by(Incident.first_seen.desc()).limit(limit).offset(offset)
    return list(db.execute(stmt).scalars().all())


def _load_incident(db: Session, incident_id: str, tenant_id: str = "default") -> Incident:
    stmt = (
        select(Incident)
        .where(Incident.incident_id == incident_id, Incident.tenant_id == tenant_id)
        .options(
            selectinload(Incident.event_types),
            selectinload(Incident.notes),
            selectinload(Incident.findings),
        )
    )
    incident = db.execute(stmt).scalar_one_or_none()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _collect_evidence(
    db: Session,
    findings: list[Finding],
    limit: int,
    tenant_id: str = "default",
) -> tuple[list[str], list[SecurityEventOut], bool]:
    """Return deduplicated evidence IDs, the loaded events, and a truncation flag."""
    evidence_ids: list[str] = []
    for finding in findings:
        for event_id in finding.evidence_event_ids or []:
            if event_id not in evidence_ids:
                evidence_ids.append(event_id)

    selected_ids = evidence_ids[:limit]
    events: list[SecurityEventOut] = []
    if selected_ids:
        rows = (
            db.execute(
                select(SecurityEvent)
                .where(
                    SecurityEvent.event_id.in_(selected_ids),
                    SecurityEvent.tenant_id == tenant_id,
                )
                .order_by(SecurityEvent.timestamp.asc())
            )
            .scalars()
            .all()
        )
        events = [SecurityEventOut.model_validate(row) for row in rows]

    return evidence_ids, events, len(evidence_ids) > len(selected_ids)


def _stored_ai_explanation(incident: Incident) -> AIExplainResponse | None:
    """Return a previously generated AI explanation, if it is still valid."""
    if not incident.ai_explanation:
        return None
    try:
        return AIExplainResponse.model_validate(incident.ai_explanation)
    except ValidationError:
        logger.warning("Ignoring stored AI explanation with an invalid shape: %s", incident.incident_id)
        return None


def _deterministic_explanation(
    incident: Incident,
    findings: list[Finding],
    evidence_ids: list[str],
    truncated: bool,
    *,
    reason: str | None = None,
) -> AIExplainResponse:
    """Build a safe, rule-derived explanation without calling an LLM."""
    settings = get_settings()
    possible: list[str] = []
    checks: list[str] = []
    used: list[str] = []

    for finding in findings:
        if finding.explanation and finding.explanation not in possible:
            possible.append(finding.explanation)
        for check in RULE_INVESTIGATION_CHECKS.get(finding.rule_id, []):
            if check not in checks:
                checks.append(check)
        for event_id in finding.evidence_event_ids:
            if event_id not in used:
                used.append(event_id)

    lead = max(findings, key=lambda item: (SEVERITY_ORDER.get(item.severity, 0), item.risk_score)) if findings else None
    summary = (
        f"Incident {incident.incident_id} groups {len(findings)} finding(s) at "
        f"{incident.severity} severity for {incident.account or 'an unknown account'} "
        f"from {incident.source_ip or 'an unknown source'}."
    )
    if lead is not None:
        summary = f"{summary} Lead rule: {lead.rule_name}."

    configured = settings.ai_is_configured
    if reason is None:
        reason = (
            "No AI explanation has been generated for this incident yet; deterministic summary shown."
            if configured
            else "No AI provider configured; deterministic summary used."
        )

    return AIExplainResponse(
        mode="fallback" if configured else "deterministic",
        explanation=AIExplanation(
            summary=summary[:4000],
            evidence_used=used[:100],
            possible_explanations=(possible or ["The deterministic rules found no additional context."])[:10],
            uncertainty=(
                "This summary is derived only from deterministic rule evidence. "
                "It is not a confirmed diagnosis and must be verified by an analyst."
            ),
            recommended_checks=(checks or ["Review the linked events and confirm expected activity."])[:12],
        ),
        warning="AI output is advisory — verify before taking action.",
        provider="deterministic",
        model=None,
        reason=reason,
        generated_at=utcnow(),
        evidence_event_ids=evidence_ids,
        evidence_truncated=truncated,
    )


def _build_incident_detail(db: Session, incident: Incident) -> IncidentDetail:
    findings = list(
        db.execute(
            select(Finding)
            .where(Finding.incident_id == incident.incident_id)
            .order_by(Finding.window_start.desc(), Finding.id.desc())
        )
        .scalars()
        .all()
    )

    evidence_ids, evidence_events, truncated = _collect_evidence(
        db, findings, MAX_INCIDENT_EVIDENCE, incident.tenant_id
    )

    explanation = _stored_ai_explanation(incident) or _deterministic_explanation(
        incident,
        findings,
        evidence_ids,
        truncated=truncated,
    )

    return IncidentDetail(
        incident_id=incident.incident_id,
        title=incident.title,
        severity=incident.severity,
        status=incident.status,
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        account=incident.account,
        source_ip=incident.source_ip,
        rule_ids=incident.rule_ids or [],
        finding_count=incident.finding_count,
        risk_score=incident.risk_score,
        event_types=[row.event_type for row in incident.event_types],
        has_ai_explanation=explanation.mode == "ai",
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        findings=[FindingOut.model_validate(finding) for finding in findings],
        evidence_events=evidence_events,
        evidence_total=len(evidence_ids),
        evidence_truncated=truncated,
        notes=[IncidentNoteOut.model_validate(note) for note in incident.notes],
        ai_explanation=explanation,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentDetail, summary="Incident detail")
async def incident_detail(
    incident_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    incident = _load_incident(db, incident_id, ctx.tenant_id)
    return _build_incident_detail(db, incident)


@router.patch("/incidents/{incident_id}", response_model=IncidentDetail, summary="Update incident status/notes")
async def update_incident(
    incident_id: str,
    update: IncidentUpdate = Body(...),
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    incident = _load_incident(db, incident_id, ctx.tenant_id)

    if update.status is not None:
        incident.status = update.status.value
    if update.note:
        db.add(
            IncidentNote(
                incident_id=incident.incident_id,
                author=update.author or ctx.name,
                note=update.note,
                tenant_id=ctx.tenant_id,
            )
        )

    db.add(incident)
    db.commit()
    # Reload with fresh relationships so the response includes the new note.
    db.expire_all()
    incident = _load_incident(db, incident_id, ctx.tenant_id)
    return _build_incident_detail(db, incident)


@router.get("/incidents/{incident_id}/export", summary="Export sanitized incident report")
async def export_incident(
    incident_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    incident = _load_incident(db, incident_id, ctx.tenant_id)
    findings = list(
        db.execute(select(Finding).where(Finding.incident_id == incident_id)).scalars().all()
    )
    return {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "first_seen": incident.first_seen.isoformat() if incident.first_seen else None,
        "last_seen": incident.last_seen.isoformat() if incident.last_seen else None,
        "account": incident.account,
        "source_ip": incident.source_ip,
        "rule_ids": incident.rule_ids or [],
        "finding_count": incident.finding_count,
        "risk_score": incident.risk_score,
        "mitre": mitre_for_rules(incident.rule_ids or []),
        "created_at": incident.created_at.isoformat() if incident.created_at else None,
        "updated_at": incident.updated_at.isoformat() if incident.updated_at else None,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "rule_name": finding.rule_name,
                "severity": finding.severity,
                "explanation": finding.explanation,
                "observed_count": finding.observed_count,
                "evidence_event_ids": finding.evidence_event_ids,
                "risk_score": finding.risk_score,
            }
            for finding in findings
        ],
        "notes": [
            {
                "author": note.author,
                "note": note.note,
                "created_at": note.created_at.isoformat() if note.created_at else None,
            }
            for note in incident.notes
        ],
        "event_count": len({event_id for finding in findings for event_id in finding.evidence_event_ids}),
    }


@router.post(
    "/incidents/{incident_id}/explain",
    response_model=AIExplainResponse,
    summary="Generate an incident explanation (AI optional)",
)
async def explain_incident(
    incident_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    """Run the optional AI layer, persisting a successful result.

    When AI is disabled, unconfigured, rate-limited, or returns invalid output,
    the deterministic rule summary is returned instead.  The endpoint never
    fails because of a provider problem.
    """
    settings = get_settings()
    incident = _load_incident(db, incident_id, ctx.tenant_id)
    findings = list(
        db.execute(select(Finding).where(Finding.incident_id == incident_id)).scalars().all()
    )
    evidence_ids, evidence_events, truncated = _collect_evidence(
        db, findings, MAX_INCIDENT_EVIDENCE, ctx.tenant_id
    )

    if not settings.ai_is_configured:
        return _deterministic_explanation(
            incident, findings, evidence_ids, truncated=truncated
        )

    ai_events = evidence_events[: settings.ai_max_evidence_events]
    result = await generate_explanation(
        incident=incident,
        findings=findings,
        evidence_events=ai_events,
        settings=settings,
        evidence_truncated=truncated or len(evidence_ids) > len(ai_events),
    )

    if result.explanation is None:
        return _deterministic_explanation(
            incident,
            findings,
            evidence_ids,
            truncated=truncated,
            reason=result.reason,
        )

    response = AIExplainResponse(
        mode="ai",
        explanation=result.explanation,
        warning="AI output is advisory — verify before taking action.",
        provider=result.provider,
        model=result.model,
        reason=None,
        generated_at=utcnow(),
        evidence_event_ids=[event.event_id for event in ai_events],
        evidence_truncated=truncated or len(evidence_ids) > len(ai_events),
    )

    # Cache the last good explanation so page loads do not re-call the provider.
    try:
        incident.ai_explanation = response.model_dump(mode="json")
        db.add(incident)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.warning("Could not persist AI explanation for %s", incident_id, exc_info=True)

    return response


# ----------------------------------------------------------------------
# Findings, rules and AI status
# ----------------------------------------------------------------------


@router.get("/findings", response_model=list[FindingOut], summary="List findings")
async def list_findings(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
    rule_id: str | None = Query(default=None, description="Filter by rule id"),
    severity: str | None = Query(default=None, description="Filter by severity"),
    account: str | None = Query(default=None, description="Filter by account"),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
) -> Any:
    stmt = select(Finding).where(Finding.tenant_id == ctx.tenant_id)
    if rule_id:
        stmt = stmt.where(Finding.rule_id == rule_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if account:
        stmt = stmt.where(Finding.account == account)
    stmt = stmt.order_by(Finding.window_start.desc()).limit(limit).offset(offset)
    return list(db.execute(stmt).scalars().all())


@router.get("/rules", summary="List detection rules")
async def list_rules(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
) -> Any:
    return [
        {
            "rule_id": rule_id,
            "title": RULE_TITLES[rule_id],
            "event_types": list(RULE_EVENT_TYPES[rule_id]),
            "investigation_checks": RULE_INVESTIGATION_CHECKS.get(rule_id, []),
            "framework": mitre_for_rule(rule_id)["framework"],
            "tactics": mitre_for_rule(rule_id)["tactics"],
            "techniques": mitre_for_rule(rule_id)["techniques"],
        }
        for rule_id in RULE_TITLES
    ]


@router.get("/ai/status", response_model=AIStatus, summary="Report optional AI configuration")
async def ai_status(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
) -> Any:
    settings = get_settings()
    configured = settings.ai_is_configured
    preset = settings.ai_preset
    label = str(preset.get("label") or settings.ai_provider_key)
    free_tier = preset.get("free_tier")

    if not settings.ai_enabled:
        detail = "AI is disabled (AI_ENABLED=false); deterministic explanations only."
    elif not settings.resolved_ai_base_url or not settings.resolved_ai_model:
        detail = "AI is enabled but the provider configuration is incomplete; deterministic explanations only."
    elif settings.ai_requires_api_key and not settings.ai_api_key_present:
        detail = (
            f"AI is enabled for {label}, but AI_API_KEY is not set; "
            "deterministic explanations only."
        )
    else:
        detail = f"{label} · {settings.resolved_ai_model}"
        if free_tier:
            detail = f"{detail} · {free_tier}"

    return AIStatus(
        configured=configured,
        provider=settings.ai_provider_key,
        model=settings.resolved_ai_model,
        detail=detail,
        base_url=settings.resolved_ai_base_url or None,
        free_tier=str(free_tier) if free_tier else None,
    )
