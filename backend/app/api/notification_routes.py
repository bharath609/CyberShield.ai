"""Alert channel management and delivery-log routes."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.session import get_db
from app.models.incident import Incident
from app.models.notification import NotificationChannel, NotificationDelivery
from app.schemas.platform import ChannelCreate, ChannelUpdate, DeliveryOut
from app.services.auth import AuthContext, record_audit, require_role
from app.services.notifications import (
    CHANNEL_TYPES,
    dispatch_incident,
    mask_config,
    merge_masked_config,
    test_channel,
)

router = APIRouter(prefix="/api/v1", tags=["Alerts"])


def _channel_payload(channel: NotificationChannel) -> dict[str, Any]:
    return {
        "id": channel.id,
        "name": channel.name,
        "channel_type": channel.channel_type,
        "config": mask_config(channel.config),
        "enabled": channel.enabled,
        "min_severity": channel.min_severity,
        "created_at": channel.created_at,
        "updated_at": channel.updated_at,
    }


def _validate_channel_config(channel_type: str, config: dict[str, Any]) -> None:
    if not isinstance(config, dict):
        raise HTTPException(status_code=400, detail="config must be an object")
    if channel_type == "email":
        if not str(config.get("host") or "").strip():
            raise HTTPException(status_code=400, detail="email channel requires 'host'")
        recipients = config.get("to_addresses") or config.get("to")
        if not recipients:
            raise HTTPException(status_code=400, detail="email channel requires 'to_addresses'")
    elif channel_type in {"slack", "teams"}:
        url = str(config.get("webhook_url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="webhook_url must be an http(s) URL")
    elif channel_type == "webhook":
        url = str(config.get("url") or config.get("webhook_url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="url must be an http(s) URL")


def _channel_or_404(db: Session, channel_id: int, tenant_id: str) -> NotificationChannel:
    channel = db.get(NotificationChannel, channel_id)
    if channel is None or channel.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Notification channel not found")
    return channel


@router.get("/notification-channels/types", summary="Describe supported alert channel types")
async def channel_types(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
) -> Any:
    return {
        "email": {
            "label": "Email (SMTP)",
            "fields": ["host", "port", "use_tls", "username", "password", "from_address", "to_addresses"],
        },
        "slack": {"label": "Slack incoming webhook", "fields": ["webhook_url"]},
        "teams": {"label": "Microsoft Teams webhook", "fields": ["webhook_url"]},
        "webhook": {"label": "Generic JSON webhook", "fields": ["url"]},
    }


@router.get("/notification-channels", summary="List alert channels")
async def list_channels(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    rows = db.execute(
        select(NotificationChannel)
        .where(NotificationChannel.tenant_id == ctx.tenant_id)
        .order_by(NotificationChannel.id)
    ).scalars().all()
    return [_channel_payload(channel) for channel in rows]


@router.post("/notification-channels", summary="Create an alert channel")
async def create_channel(
    payload: ChannelCreate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    if payload.channel_type not in CHANNEL_TYPES:
        raise HTTPException(status_code=400, detail="Unsupported channel type")
    config = merge_masked_config(payload.config, {})
    _validate_channel_config(payload.channel_type, config)
    channel = NotificationChannel(
        tenant_id=ctx.tenant_id,
        name=payload.name.strip(),
        channel_type=payload.channel_type,
        config=config,
        enabled=payload.enabled,
        min_severity=payload.min_severity,
    )
    db.add(channel)
    db.flush()
    record_audit(
        db, ctx.tenant_id, ctx.email, "channel.create", channel.name, {"id": channel.id}
    )
    db.commit()
    db.refresh(channel)
    return _channel_payload(channel)


@router.patch("/notification-channels/{channel_id}", summary="Update an alert channel")
async def update_channel(
    channel_id: int,
    payload: ChannelUpdate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    channel = _channel_or_404(db, channel_id, ctx.tenant_id)
    if payload.name is not None:
        channel.name = payload.name.strip()
    if payload.config is not None:
        merged = merge_masked_config(payload.config, channel.config)
        _validate_channel_config(channel.channel_type, merged)
        channel.config = merged
    if payload.enabled is not None:
        channel.enabled = payload.enabled
    if payload.min_severity is not None:
        channel.min_severity = payload.min_severity
    record_audit(
        db, ctx.tenant_id, ctx.email, "channel.update", channel.name, {"id": channel.id}
    )
    db.add(channel)
    db.commit()
    db.refresh(channel)
    return _channel_payload(channel)


@router.delete("/notification-channels/{channel_id}", summary="Delete an alert channel")
async def delete_channel(
    channel_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    channel = _channel_or_404(db, channel_id, ctx.tenant_id)
    name = channel.name
    db.delete(channel)
    record_audit(db, ctx.tenant_id, ctx.email, "channel.delete", name, {"id": channel_id})
    db.commit()
    return {"deleted": True, "id": channel_id}


@router.post(
    "/notification-channels/{channel_id}/test",
    response_model=DeliveryOut,
    summary="Send a test alert through a channel",
)
async def test_channel_route(
    channel_id: int,
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    channel = _channel_or_404(db, channel_id, ctx.tenant_id)
    delivery = test_channel(db, channel, ctx.email, get_settings())
    return DeliveryOut.model_validate(delivery)


@router.get(
    "/notification-deliveries",
    response_model=list[DeliveryOut],
    summary="List alert delivery attempts",
)
async def list_deliveries(
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    rows = db.execute(
        select(NotificationDelivery)
        .where(NotificationDelivery.tenant_id == ctx.tenant_id)
        .order_by(NotificationDelivery.created_at.desc(), NotificationDelivery.id.desc())
        .limit(limit)
    ).scalars().all()
    return list(rows)


@router.post(
    "/incidents/{incident_id}/notify",
    response_model=list[DeliveryOut],
    summary="Send an incident alert to all matching channels now",
)
async def notify_incident(
    incident_id: str,
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    incident = db.execute(
        select(Incident).where(
            Incident.incident_id == incident_id, Incident.tenant_id == ctx.tenant_id
        )
    ).scalar_one_or_none()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    settings = get_settings()
    # Manual notifications ignore the global minimum so an analyst can always escalate.
    original = settings.notification_min_severity
    try:
        settings.notification_min_severity = "low"
        deliveries = dispatch_incident(db, ctx.tenant_id, incident, settings=settings)
    finally:
        settings.notification_min_severity = original
    record_audit(
        db,
        ctx.tenant_id,
        ctx.email,
        "incident.notify",
        incident_id,
        {"deliveries": len(deliveries)},
    )
    db.commit()
    return [DeliveryOut.model_validate(delivery) for delivery in deliveries]
