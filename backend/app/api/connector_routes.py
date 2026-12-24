"""Live connector management and webhook ingestion routes."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.time import to_naive_utc, utcnow
from app.db.session import get_db
from app.models.connector import Connector
from app.models.tenant import Tenant
from app.schemas.common import IngestResult
from app.schemas.platform import ConnectorCreate, ConnectorUpdate
from app.services.auth import AuthContext, record_audit, require_role
from app.services.connectors import (
    CONNECTOR_TYPES,
    connector_payload,
    find_connector_by_token,
    issue_connector_token,
    map_records,
    merge_connector_config,
    run_connector_sync,
)
from app.services.detection import run_detection
from app.services.ingestion import ingest_rows
from app.services.playbooks import evaluate_playbooks

router = APIRouter(prefix="/api/v1", tags=["Live connectors"])


def _connector_or_404(db: Session, connector_id: int, tenant_id: str) -> Connector:
    connector = db.get(Connector, connector_id)
    if connector is None or connector.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="Connector not found")
    return connector


@router.get("/connectors/types", summary="Describe supported connector types")
async def connector_types(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
) -> Any:
    return CONNECTOR_TYPES


@router.get("/connectors", summary="List configured connectors")
async def list_connectors(
    ctx: AuthContext = Depends(require_role("admin", "analyst", "viewer")),
    db: Session = Depends(get_db),
) -> Any:
    rows = db.execute(
        select(Connector)
        .where(Connector.tenant_id == ctx.tenant_id)
        .order_by(Connector.created_at)
    ).scalars().all()
    return [connector_payload(db, connector) for connector in rows]


@router.post("/connectors", summary="Create a connector")
async def create_connector(
    payload: ConnectorCreate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    if payload.source_type not in CONNECTOR_TYPES:
        raise HTTPException(status_code=400, detail=f"Unknown connector type '{payload.source_type}'")
    config = merge_connector_config(payload.source_type, payload.config, {})
    connector = Connector(
        tenant_id=ctx.tenant_id,
        name=payload.name.strip(),
        source_type=payload.source_type,
        config=config,
        enabled=payload.enabled,
        sync_interval_seconds=payload.sync_interval_seconds,
    )
    db.add(connector)
    db.flush()
    response: dict[str, Any] = {"connector": connector_payload(db, connector)}
    if payload.source_type == "webhook":
        token = issue_connector_token(connector)
        db.flush()
        response["connector"] = connector_payload(db, connector)
        response["ingest_token"] = token
        response["ingest_url"] = f"/api/v1/connectors/webhook/{token}"
    record_audit(
        db,
        ctx.tenant_id,
        ctx.email,
        "connector.create",
        connector.name,
        {"source_type": connector.source_type, "connector_id": connector.id},
    )
    db.commit()
    db.refresh(connector)
    response["connector"] = connector_payload(db, connector)
    return response


@router.patch("/connectors/{connector_id}", summary="Update a connector")
async def update_connector(
    connector_id: int,
    payload: ConnectorUpdate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    connector = _connector_or_404(db, connector_id, ctx.tenant_id)
    if payload.name is not None:
        connector.name = payload.name.strip()
    if payload.config is not None:
        connector.config = merge_connector_config(
            connector.source_type, payload.config, connector.config
        )
    if payload.enabled is not None:
        connector.enabled = payload.enabled
    if payload.sync_interval_seconds is not None:
        connector.sync_interval_seconds = payload.sync_interval_seconds
    record_audit(
        db, ctx.tenant_id, ctx.email, "connector.update", connector.name, {"id": connector.id}
    )
    db.add(connector)
    db.commit()
    db.refresh(connector)
    return connector_payload(db, connector)


@router.delete("/connectors/{connector_id}", summary="Delete a connector")
async def delete_connector(
    connector_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    connector = _connector_or_404(db, connector_id, ctx.tenant_id)
    name = connector.name
    db.delete(connector)
    record_audit(db, ctx.tenant_id, ctx.email, "connector.delete", name, {"id": connector_id})
    db.commit()
    return {"deleted": True, "id": connector_id}


@router.post("/connectors/{connector_id}/rotate-token", summary="Rotate a push connector token")
async def rotate_token(
    connector_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    connector = _connector_or_404(db, connector_id, ctx.tenant_id)
    if connector.source_type != "webhook":
        raise HTTPException(status_code=400, detail="Only webhook connectors use an ingest token")
    token = issue_connector_token(connector)
    record_audit(
        db, ctx.tenant_id, ctx.email, "connector.rotate_token", connector.name, {"id": connector.id}
    )
    db.add(connector)
    db.commit()
    db.refresh(connector)
    return {
        "connector": connector_payload(db, connector),
        "ingest_token": token,
        "ingest_url": f"/api/v1/connectors/webhook/{token}",
    }


@router.post("/connectors/{connector_id}/sync", summary="Pull events from a connector now")
async def sync_connector(
    connector_id: int,
    ctx: AuthContext = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
) -> Any:
    connector = _connector_or_404(db, connector_id, ctx.tenant_id)
    if connector.source_type == "webhook":
        raise HTTPException(
            status_code=400,
            detail="Webhook connectors are push-based; send events to the ingest URL instead.",
        )
    result = run_connector_sync(db, connector, get_settings())
    record_audit(
        db,
        ctx.tenant_id,
        ctx.email,
        "connector.sync",
        connector.name,
        {k: result.get(k) for k in ("status", "accepted", "rejected", "duplicates", "error")},
    )
    db.commit()
    return result


@router.post(
    "/connectors/webhook/{token}",
    response_model=IngestResult,
    summary="Push events from a log forwarder using a connector token",
)
async def connector_webhook(
    token: str,
    payload: Any = Body(..., description="An event object or list of event objects"),
    db: Session = Depends(get_db),
) -> Any:
    connector = find_connector_by_token(db, token)
    if connector is None or connector.source_type != "webhook":
        raise HTTPException(status_code=401, detail="Invalid connector token")
    if not connector.enabled:
        raise HTTPException(status_code=403, detail="Connector is disabled")
    tenant = db.get(Tenant, connector.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=403, detail="Organization is inactive")

    settings = get_settings()
    rows = map_records(connector.source_type, payload)
    if isinstance(payload, dict) and not isinstance(payload.get("events"), list):
        rows = [payload]
    elif isinstance(payload, list):
        rows = [row for row in payload if isinstance(row, dict)]
    if not rows:
        raise HTTPException(status_code=400, detail="payload contains no events")
    if len(rows) > settings.upload_max_rows:
        raise HTTPException(
            status_code=413,
            detail=f"payload exceeds the {settings.upload_max_rows}-row ingestion limit",
        )

    ingestion = ingest_rows(db, rows, settings, tenant_id=connector.tenant_id, start_row=1)
    run_detection(db, settings, tenant_id=connector.tenant_id)
    evaluate_playbooks(db, settings, connector.tenant_id)
    connector = db.get(Connector, connector.id) or connector
    connector.last_sync_at = to_naive_utc(utcnow())
    connector.last_status = "ok"
    connector.last_error = None
    connector.last_event_count = ingestion.accepted
    db.add(connector)
    db.commit()
    return ingestion
