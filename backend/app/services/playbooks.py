"""Approval-gated defensive response playbooks.

Playbooks match incidents by rule and severity and request safe defensive
actions. High-impact containment actions always require a human approval.
When ``RESPONSE_DRY_RUN=true`` (the default) containment actions are recorded
as ``simulated`` and nothing external is touched. In live mode they are sent
to the configured response webhook.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.time import utcnow
from app.models.finding import Finding
from app.models.incident import Incident, IncidentNote
from app.models.playbook import Playbook, ResponseAction
from app.rules.base import mitre_for_rules
from app.services.auth import record_audit
from app.services.notifications import dispatch_incident

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

ACTION_SPECS: dict[str, dict[str, Any]] = {
    "notify_channel": {
        "label": "Send alert",
        "description": "Send the incident to matching email / Slack / Teams / webhook channels.",
        "high_impact": False,
    },
    "generate_report": {
        "label": "Generate report",
        "description": "Snapshot the incident, findings, MITRE mapping and notes for download.",
        "high_impact": False,
    },
    "disable_account": {
        "label": "Disable account",
        "description": "Containment: disable the compromised account (requires approval).",
        "high_impact": True,
    },
    "revoke_sessions": {
        "label": "Revoke sessions",
        "description": "Containment: revoke active sessions/tokens for the account (requires approval).",
        "high_impact": True,
    },
    "block_ip": {
        "label": "Block source IP",
        "description": "Containment: block the attacker source IP at the edge (requires approval).",
        "high_impact": True,
    },
    "isolate_host": {
        "label": "Isolate host",
        "description": "Containment: isolate a host via the response webhook (requires approval).",
        "high_impact": True,
    },
}

STARTER_PLAYBOOKS: tuple[dict[str, Any], ...] = (
    {
        "name": "Alert on high-severity incidents",
        "description": "Sends high-severity incidents to configured alert channels and stores a report snapshot.",
        "rule_ids": [],
        "min_severity": "high",
        "actions": [
            {"type": "notify_channel", "params": {}},
            {"type": "generate_report", "params": {}},
        ],
        "requires_approval": False,
        "is_starter": True,
    },
    {
        "name": "Contain suspected compromised identity",
        "description": "Requests account disable + session revocation for takeover, MFA fatigue, travel, and AI-agent abuse incidents.",
        "rule_ids": ["AUTH-003", "AUTH-004", "AUTH-005", "ACCESS-002", "AI-002"],
        "min_severity": "high",
        "actions": [
            {"type": "disable_account", "params": {}},
            {"type": "revoke_sessions", "params": {}},
        ],
        "requires_approval": True,
        "is_starter": True,
    },
    {
        "name": "Contain malicious AI agent activity",
        "description": "Requests source IP blocking and a report snapshot when an AI agent reaches sensitive data.",
        "rule_ids": ["AI-002"],
        "min_severity": "high",
        "actions": [
            {"type": "block_ip", "params": {}},
            {"type": "generate_report", "params": {}},
        ],
        "requires_approval": True,
        "is_starter": True,
    },
)


def seed_starter_playbooks(db: Session, tenant_id: str) -> int:
    """Give a new tenant useful starter playbooks (idempotent)."""
    existing = db.execute(
        select(Playbook.id).where(Playbook.tenant_id == tenant_id).limit(1)
    ).first()
    if existing is not None:
        return 0
    created = 0
    for definition in STARTER_PLAYBOOKS:
        db.add(
            Playbook(
                tenant_id=tenant_id,
                name=definition["name"],
                description=definition["description"],
                rule_ids=list(definition["rule_ids"]),
                min_severity=definition["min_severity"],
                actions=list(definition["actions"]),
                requires_approval=definition["requires_approval"],
                enabled=True,
                is_starter=True,
                created_by="system",
            )
        )
        created += 1
    db.flush()
    return created


def _action_target(action_type: str, incident: Incident, params: dict[str, Any]) -> str | None:
    if action_type in {"disable_account", "revoke_sessions"}:
        return incident.account
    if action_type == "block_ip":
        return incident.source_ip
    if action_type == "isolate_host":
        return str(params.get("host") or params.get("target") or "") or incident.account
    if action_type == "notify_channel":
        channel_id = params.get("channel_id")
        return str(channel_id) if channel_id else "all enabled channels"
    return incident.incident_id


def build_incident_report(db: Session, incident: Incident) -> dict[str, Any]:
    findings = list(
        db.execute(
            select(Finding)
            .where(Finding.incident_id == incident.incident_id)
            .order_by(Finding.window_start.desc())
        )
        .scalars()
        .all()
    )
    notes = list(
        db.execute(
            select(IncidentNote)
            .where(IncidentNote.incident_id == incident.incident_id)
            .order_by(IncidentNote.created_at.asc())
        )
        .scalars()
        .all()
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
            for note in notes
        ],
        "generated_at": utcnow().isoformat(),
    }


def _incident_snapshot(incident: Incident) -> dict[str, Any]:
    return {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "account": incident.account,
        "source_ip": incident.source_ip,
        "rule_ids": list(incident.rule_ids or []),
        "finding_count": incident.finding_count,
        "risk_score": incident.risk_score,
    }


def _post_response_webhook(
    settings: Settings,
    action: ResponseAction,
    incident: Incident | None,
    actor: str,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    url = (settings.response_webhook_url or "").strip()
    if not url:
        return False, None, "RESPONSE_WEBHOOK_URL is not configured"
    payload = {
        "action": action.action_type,
        "target": action.target,
        "incident": _incident_snapshot(incident) if incident else {"incident_id": action.incident_id},
        "parameters": action.parameters or {},
        "requested_by": action.requested_by,
        "approved_by": action.approved_by,
        "actor": actor,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(
        settings.auth_secret_value.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()
    try:
        response = httpx.post(
            url,
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-CyberShield-Signature": f"sha256={signature}",
            },
            timeout=settings.connector_http_timeout_seconds,
        )
        response.raise_for_status()
        return True, {"http_status": response.status_code}, None
    except Exception as exc:  # noqa: BLE001
        return False, None, str(exc)[:500]


def execute_action(
    db: Session,
    settings: Settings,
    action: ResponseAction,
    *,
    actor: str = "system",
) -> ResponseAction:
    """Execute one approved (or auto-approved) response action safely."""
    incident = db.execute(
        select(Incident).where(
            Incident.tenant_id == action.tenant_id,
            Incident.incident_id == action.incident_id,
        )
    ).scalar_one_or_none()

    action_type = action.action_type
    params = action.parameters or {}
    result: dict[str, Any] = {}

    if action_type == "notify_channel":
        if incident is None:
            action.status = "failed"
            action.error = "Incident no longer exists"
        else:
            channel_id = params.get("channel_id")
            deliveries = dispatch_incident(
                db,
                action.tenant_id,
                incident,
                settings=settings,
                channel_id=int(channel_id) if channel_id else None,
            )
            result = {
                "deliveries": [
                    {
                        "channel": delivery.channel_name,
                        "status": delivery.status,
                        "detail": delivery.detail,
                    }
                    for delivery in deliveries
                ],
                "note": (
                    "No enabled notification channels configured"
                    if not deliveries
                    else f"{len(deliveries)} delivery attempt(s)"
                ),
            }
            if deliveries and all(delivery.status == "failed" for delivery in deliveries):
                action.status = "failed"
                action.error = "All notification deliveries failed"
            else:
                action.status = "executed"
    elif action_type == "generate_report":
        if incident is None:
            action.status = "failed"
            action.error = "Incident no longer exists"
        else:
            result = {"report": build_incident_report(db, incident)}
            action.status = "executed"
    elif action_type in ACTION_SPECS:
        if not action.target:
            action.status = "failed"
            action.error = "Action has no target (incident account/source is empty)"
        elif settings.response_dry_run:
            result = {
                "dry_run": True,
                "target": action.target,
                "message": f"Simulated: would {ACTION_SPECS[action_type]['label'].lower()} '{action.target}'.",
            }
            action.status = "simulated"
        else:
            ok, webhook_result, error = _post_response_webhook(
                settings, action, incident, actor
            )
            if ok:
                result = {"dry_run": False, "target": action.target, **(webhook_result or {})}
                action.status = "executed"
            else:
                action.status = "failed"
                action.error = error
    else:
        action.status = "failed"
        action.error = f"Unknown action type '{action_type}'"

    action.result = result
    action.executed_at = utcnow()
    record_audit(
        db,
        action.tenant_id,
        actor,
        f"response.{action.status}",
        action.target,
        {"action_id": action.id, "action_type": action_type, "incident_id": action.incident_id},
    )
    db.add(action)
    db.commit()
    return action


def evaluate_playbooks(
    db: Session,
    settings: Settings | None = None,
    tenant_id: str = "default",
    *,
    incident_ids: list[str] | None = None,
    actor: str = "playbook",
) -> list[ResponseAction]:
    """Match enabled playbooks against tenant incidents and queue actions."""
    settings = settings or get_settings()
    if not settings.playbooks_enabled:
        return []
    playbooks = list(
        db.execute(
            select(Playbook).where(
                Playbook.tenant_id == tenant_id, Playbook.enabled.is_(True)
            )
        )
        .scalars()
        .all()
    )
    if not playbooks:
        return []

    stmt = select(Incident).where(Incident.tenant_id == tenant_id)
    if incident_ids is not None:
        if not incident_ids:
            return []
        stmt = stmt.where(Incident.incident_id.in_(incident_ids))
    incidents = list(db.execute(stmt).scalars().all())

    created: list[ResponseAction] = []
    for incident in incidents:
        for playbook in playbooks:
            incident_rank = SEVERITY_RANK.get(incident.severity, 1)
            if incident_rank < SEVERITY_RANK.get(playbook.min_severity or "high", 3):
                continue
            required_rules = set(playbook.rule_ids or [])
            if required_rules and not required_rules.intersection(incident.rule_ids or []):
                continue

            existing = list(
                db.execute(
                    select(ResponseAction).where(
                        ResponseAction.tenant_id == tenant_id,
                        ResponseAction.playbook_id == playbook.id,
                        ResponseAction.incident_id == incident.incident_id,
                    )
                )
                .scalars()
                .all()
            )
            existing_keys = {(item.action_type, item.target) for item in existing}

            for definition in playbook.actions or []:
                action_type = str(definition.get("type") or "")
                params = dict(definition.get("params") or {})
                if action_type not in ACTION_SPECS:
                    continue
                target = _action_target(action_type, incident, params)
                if (action_type, target) in existing_keys:
                    continue
                spec = ACTION_SPECS[action_type]
                needs_approval = bool(playbook.requires_approval or spec["high_impact"])
                action = ResponseAction(
                    tenant_id=tenant_id,
                    playbook_id=playbook.id,
                    playbook_name=playbook.name,
                    incident_id=incident.incident_id,
                    action_type=action_type,
                    target=target,
                    parameters=params,
                    status="pending_approval" if needs_approval else "approved",
                    requested_by=actor,
                )
                db.add(action)
                db.flush()
                existing_keys.add((action_type, target))
                created.append(action)
                if not needs_approval:
                    execute_action(db, settings, action, actor=actor)
                else:
                    record_audit(
                        db,
                        tenant_id,
                        actor,
                        "response.requested",
                        target,
                        {
                            "action_id": action.id,
                            "action_type": action_type,
                            "incident_id": incident.incident_id,
                        },
                    )
                    db.commit()

    return created


def approve_action(
    db: Session,
    settings: Settings,
    action: ResponseAction,
    actor: str,
) -> ResponseAction:
    if action.status != "pending_approval":
        raise ValueError(f"action is '{action.status}', not pending approval")
    action.approved_by = actor
    action.approved_at = utcnow()
    action.status = "approved"
    db.add(action)
    db.commit()
    return execute_action(db, settings, action, actor=actor)


def reject_action(db: Session, action: ResponseAction, actor: str) -> ResponseAction:
    if action.status != "pending_approval":
        raise ValueError(f"action is '{action.status}', not pending approval")
    action.rejected_by = actor
    action.status = "rejected"
    action.executed_at = utcnow()
    record_audit(
        db,
        action.tenant_id,
        actor,
        "response.rejected",
        action.target,
        {"action_id": action.id, "incident_id": action.incident_id},
    )
    db.add(action)
    db.commit()
    return action
