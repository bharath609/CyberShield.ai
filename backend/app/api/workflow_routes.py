"""Tenant-scoped workflow status for onboarding and pending approvals.

The console uses this endpoint to show a guided first-run checklist and to
surface response actions that are waiting for an administrator decision. All
counts are scoped to the caller's tenant and require only read access.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import get_db
from app.models.connector import Connector
from app.models.event import SecurityEvent
from app.models.incident import Incident
from app.models.notification import NotificationChannel
from app.models.playbook import Playbook, ResponseAction
from app.schemas.platform import WorkflowStatus
from app.services.auth import AuthContext, require_role

router = APIRouter(prefix="/api/v1", tags=["Workflow"])


def _count(db: Session, model: Any, *conditions: Any) -> int:
    return int(
        db.execute(select(func.count(model.id)).where(*conditions)).scalar() or 0
    )


@router.get(
    "/workflow/status",
    response_model=WorkflowStatus,
    summary="Onboarding progress and pending approvals for the current workspace",
)
async def workflow_status(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    tenant_id = ctx.tenant_id
    settings = get_settings()

    events_total = _count(db, SecurityEvent, SecurityEvent.tenant_id == tenant_id)
    last_ingested_at = db.execute(
        select(func.max(SecurityEvent.created_at)).where(
            SecurityEvent.tenant_id == tenant_id
        )
    ).scalar()

    incidents_total = _count(db, Incident, Incident.tenant_id == tenant_id)
    incidents_open = _count(
        db,
        Incident,
        Incident.tenant_id == tenant_id,
        Incident.status == "new",
    )
    pending_approvals = _count(
        db,
        ResponseAction,
        ResponseAction.tenant_id == tenant_id,
        ResponseAction.status == "pending_approval",
    )
    playbooks_total = _count(db, Playbook, Playbook.tenant_id == tenant_id)
    playbooks_enabled = _count(
        db,
        Playbook,
        Playbook.tenant_id == tenant_id,
        Playbook.enabled.is_(True),
    )
    connectors_total = _count(db, Connector, Connector.tenant_id == tenant_id)
    connectors_enabled = _count(
        db,
        Connector,
        Connector.tenant_id == tenant_id,
        Connector.enabled.is_(True),
    )
    channels_total = _count(
        db, NotificationChannel, NotificationChannel.tenant_id == tenant_id
    )
    channels_enabled = _count(
        db,
        NotificationChannel,
        NotificationChannel.tenant_id == tenant_id,
        NotificationChannel.enabled.is_(True),
    )

    return WorkflowStatus(
        events_total=events_total,
        demo_loaded=events_total > 0,
        incidents_total=incidents_total,
        incidents_open=incidents_open,
        incidents_reviewed=max(0, incidents_total - incidents_open),
        pending_approvals=pending_approvals,
        playbooks_total=playbooks_total,
        playbooks_enabled=playbooks_enabled,
        connectors_total=connectors_total,
        connectors_enabled=connectors_enabled,
        alert_channels_total=channels_total,
        alert_channels_enabled=channels_enabled,
        ai_configured=settings.ai_is_configured,
        last_ingested_at=last_ingested_at,
    )
