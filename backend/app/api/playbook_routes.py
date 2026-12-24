"""Response playbook and approval workflow routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import get_db
from app.models.playbook import Playbook, ResponseAction
from app.schemas.platform import (
    PlaybookCreate,
    PlaybookUpdate,
    ResponseActionOut,
)
from app.services.auth import AuthContext, record_audit, require_role
from app.services.playbooks import (
    ACTION_SPECS,
    approve_action,
    evaluate_playbooks,
    reject_action,
)

router = APIRouter(prefix="/api/v1", tags=["Response playbooks"])


def _playbook_payload(playbook: Playbook) -> dict[str, Any]:
    return {
        "id": playbook.id,
        "name": playbook.name,
        "description": playbook.description,
        "rule_ids": list(playbook.rule_ids or []),
        "min_severity": playbook.min_severity,
        "actions": list(playbook.actions or []),
        "requires_approval": playbook.requires_approval,
        "enabled": playbook.enabled,
        "is_starter": playbook.is_starter,
        "created_by": playbook.created_by,
        "created_at": playbook.created_at,
        "updated_at": playbook.updated_at,
    }


def _playbook_or_404(db: Session, playbook_id: int, tenant_id: str) -> Playbook:
    playbook = db.get(Playbook, playbook_id)
    if playbook is None or playbook.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return playbook


def _action_or_404(db: Session, action_id: int, tenant_id: str) -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if action is None or action.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Response action not found")
    return action


def _validate_actions(actions: list[Any]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for action in actions:
        action_type = action.type if hasattr(action, "type") else action.get("type")
        params = action.params if hasattr(action, "params") else action.get("params", {})
        if action_type not in ACTION_SPECS:
            raise HTTPException(status_code=400, detail=f"Unknown action type '{action_type}'")
        cleaned.append({"type": action_type, "params": dict(params or {})})
    return cleaned


@router.get("/playbooks/action-types", summary="Describe supported defensive actions")
async def action_types(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
) -> Any:
    return ACTION_SPECS


@router.get("/playbooks", summary="List playbooks")
async def list_playbooks(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    rows = db.execute(
        select(Playbook).where(Playbook.tenant_id == ctx.tenant_id).order_by(Playbook.id)
    ).scalars().all()
    return [_playbook_payload(playbook) for playbook in rows]


@router.post("/playbooks", summary="Create a playbook")
async def create_playbook(
    payload: PlaybookCreate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    playbook = Playbook(
        tenant_id=ctx.tenant_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        rule_ids=list(payload.rule_ids),
        min_severity=payload.min_severity,
        actions=_validate_actions(payload.actions),
        requires_approval=payload.requires_approval,
        enabled=payload.enabled,
        is_starter=False,
        created_by=ctx.email,
    )
    db.add(playbook)
    db.flush()
    record_audit(
        db, ctx.tenant_id, ctx.email, "playbook.create", playbook.name, {"id": playbook.id}
    )
    db.commit()
    db.refresh(playbook)
    return _playbook_payload(playbook)


@router.patch("/playbooks/{playbook_id}", summary="Update a playbook")
async def update_playbook(
    playbook_id: int,
    payload: PlaybookUpdate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    playbook = _playbook_or_404(db, playbook_id, ctx.tenant_id)
    if payload.name is not None:
        playbook.name = payload.name.strip()
    if payload.description is not None:
        playbook.description = payload.description.strip()
    if payload.rule_ids is not None:
        playbook.rule_ids = list(payload.rule_ids)
    if payload.min_severity is not None:
        playbook.min_severity = payload.min_severity
    if payload.actions is not None:
        playbook.actions = _validate_actions(payload.actions)
    if payload.requires_approval is not None:
        playbook.requires_approval = payload.requires_approval
    if payload.enabled is not None:
        playbook.enabled = payload.enabled
    record_audit(
        db, ctx.tenant_id, ctx.email, "playbook.update", playbook.name, {"id": playbook.id}
    )
    db.add(playbook)
    db.commit()
    db.refresh(playbook)
    return _playbook_payload(playbook)


@router.delete("/playbooks/{playbook_id}", summary="Delete a playbook")
async def delete_playbook(
    playbook_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    playbook = _playbook_or_404(db, playbook_id, ctx.tenant_id)
    name = playbook.name
    db.delete(playbook)
    record_audit(db, ctx.tenant_id, ctx.email, "playbook.delete", name, {"id": playbook_id})
    db.commit()
    return {"deleted": True, "id": playbook_id}


@router.get("/response-actions", response_model=list[ResponseActionOut], summary="List response actions")
async def list_response_actions(
    incident_id: str | None = Query(default=None),
    status: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(ResponseAction).where(ResponseAction.tenant_id == ctx.tenant_id)
    if incident_id:
        stmt = stmt.where(ResponseAction.incident_id == incident_id)
    if status:
        stmt = stmt.where(ResponseAction.status == status)
    stmt = stmt.order_by(ResponseAction.created_at.desc(), ResponseAction.id.desc()).limit(limit)
    return list(db.execute(stmt).scalars().all())


@router.post("/response-actions/evaluate", summary="Run enabled playbooks over existing incidents")
async def evaluate_now(
    payload: dict[str, Any] | None = Body(default=None),
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    incident_ids = None
    if payload and isinstance(payload.get("incident_ids"), list):
        incident_ids = [str(item) for item in payload["incident_ids"]]
    created = evaluate_playbooks(
        db, get_settings(), ctx.tenant_id, incident_ids=incident_ids, actor=ctx.email
    )
    return [ResponseActionOut.model_validate(action) for action in created]


@router.post(
    "/response-actions/{action_id}/approve",
    response_model=ResponseActionOut,
    summary="Approve a pending response action and execute it",
)
async def approve_response_action(
    action_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    action = _action_or_404(db, action_id, ctx.tenant_id)
    try:
        action = approve_action(db, get_settings(), action, ctx.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return action


@router.post(
    "/response-actions/{action_id}/reject",
    response_model=ResponseActionOut,
    summary="Reject a pending response action",
)
async def reject_response_action(
    action_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    action = _action_or_404(db, action_id, ctx.tenant_id)
    try:
        action = reject_action(db, action, ctx.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return action
