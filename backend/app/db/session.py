"""Database engine, session factory and schema bootstrap."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.base import Base

logger = logging.getLogger(__name__)

settings = get_settings()


def _ensure_sqlite_directory(database_url: str) -> None:
    """Create the parent directory for file-backed SQLite databases."""
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        return
    raw_path = database_url[len(prefix):]
    if not raw_path or raw_path == ":memory:":
        return
    path = Path(raw_path)
    if not path.is_absolute():
        return
    path.parent.mkdir(parents=True, exist_ok=True)


_ensure_sqlite_directory(settings.database_url)

engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False} if settings.database_url.startswith("sqlite") else {},
    future=True,
)


@event.listens_for(Engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:  # noqa: ANN001
    """Enable foreign keys for SQLite connections (off by default)."""
    if dbapi_connection.__class__.__module__.startswith("sqlite3"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """FastAPI dependency that yields a database session and closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _migrate_legacy_schema() -> None:
    """Add multi-tenant columns and indexes to databases created before v2.

    This is a deliberately small, idempotent forward migration: it only adds
    columns/indexes and never drops user data.
    """
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table in ("security_events", "findings", "incidents", "incident_notes"):
            if table not in tables:
                continue
            columns = {column["name"] for column in inspector.get_columns(table)}
            if "tenant_id" not in columns:
                conn.execute(
                    text(
                        f"ALTER TABLE {table} ADD COLUMN tenant_id VARCHAR(64) "
                        "NOT NULL DEFAULT 'default'"
                    )
                )
                logger.info("migrated_table_tenant_id", extra={"table": table})

        if engine.dialect.name == "sqlite" and "security_events" in tables:
            # Older builds made event_id globally unique. Multi-tenant isolation
            # needs (tenant_id, event_id) uniqueness instead.
            for index in inspector.get_indexes("security_events"):
                if index.get("unique") and index.get("column_names") == ["event_id"]:
                    conn.execute(text(f'DROP INDEX IF EXISTS "{index["name"]}"'))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_security_events_event_id "
                    "ON security_events (event_id)"
                )
            )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_security_events_tenant_event "
                    "ON security_events (tenant_id, event_id)"
                )
            )


def _bootstrap_default_tenant() -> None:
    """Ensure the local workspace exists and has starter playbooks."""
    from app.models.tenant import Tenant
    from app.services.playbooks import seed_starter_playbooks

    with SessionLocal() as db:
        tenant = db.get(Tenant, "default")
        if tenant is None:
            db.add(Tenant(id="default", name="Local workspace", slug="default", plan="local"))
            db.commit()
        seed_starter_playbooks(db, "default")
        db.commit()


def init_db() -> None:
    """Create tables that do not exist yet and run safe forward migrations.

    Importing the models module registers every table on ``Base.metadata``.
    """
    from app import models  # noqa: F401  (import side effect: table registration)

    Base.metadata.create_all(bind=engine)
    _migrate_legacy_schema()
    try:
        _bootstrap_default_tenant()
    except Exception:  # noqa: BLE001 - bootstrap must never block startup
        logger.warning("default_tenant_bootstrap_failed", exc_info=True)
    logger.info("database_ready", extra={"database_url": settings.database_url})
