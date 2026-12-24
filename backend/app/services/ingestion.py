"""Shared row ingestion used by uploads, the API, and live connectors."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.event import SecurityEvent
from app.schemas.common import IngestResult, RowError
from app.services.normalization import RowValidationError, normalize_record


def ingest_rows(
    db: Session,
    rows: list[dict[str, Any]],
    settings: Settings,
    *,
    tenant_id: str = "default",
    start_row: int = 1,
) -> IngestResult:
    """Validate and persist raw rows for one tenant, reporting row-level errors.

    Existing ``(tenant_id, event_id)`` values are counted as duplicates instead
    of raising a database constraint error.
    """
    accepted = rejected = duplicates = 0
    errors: list[RowError] = []
    existing_ids = set(
        db.execute(
            select(SecurityEvent.event_id).where(SecurityEvent.tenant_id == tenant_id)
        )
        .scalars()
        .all()
    )

    for offset, raw in enumerate(rows):
        row_number = start_row + offset
        if not isinstance(raw, dict):
            rejected += 1
            errors.append(RowError(row=row_number, field=None, message="row must be an object"))
            continue
        try:
            normalized = normalize_record(raw, row_number, settings)
        except RowValidationError as exc:
            rejected += 1
            errors.extend(exc.errors)
            continue
        except Exception as exc:  # noqa: BLE001 - defensive boundary around untrusted input
            rejected += 1
            errors.append(RowError(row=row_number, field=None, message=str(exc)))
            continue

        if normalized.event_id in existing_ids:
            duplicates += 1
            continue

        db.add(
            SecurityEvent(
                tenant_id=tenant_id,
                event_id=normalized.event_id,
                timestamp=normalized.timestamp,
                event_type=normalized.event_type,
                username=normalized.username,
                source_ip=normalized.source_ip,
                hostname=normalized.hostname,
                resource=normalized.resource,
                status=normalized.status,
                event_metadata=normalized.metadata,
            )
        )
        existing_ids.add(normalized.event_id)
        accepted += 1

    db.commit()
    return IngestResult(
        accepted=accepted,
        rejected=rejected,
        duplicates=duplicates,
        total_rows=len(rows),
        errors=errors,
    )
