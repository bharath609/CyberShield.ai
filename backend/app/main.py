"""CyberShield AI — FastAPI backend entry point."""

from __future__ import annotations

import asyncio
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path

# Add this repository's backend directory to the very front of sys.path
# so that our local `app.*` packages shadow any installed copies.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.core.config import get_settings
from app.core.time import utcnow
from app.db.session import init_db

settings = get_settings()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Create any missing tables and start the optional connector scheduler."""
    init_db()
    if settings.auth_enabled and settings.auth_secret_is_default:
        logger.warning(
            "AUTH_ENABLED=true with the default AUTH_SECRET; set a long random "
            "AUTH_SECRET before exposing this instance."
        )

    scheduler_task: asyncio.Task | None = None
    if settings.connector_sync_enabled:
        from app.services.connectors import sync_all_due_connectors

        async def _scheduler() -> None:
            while True:
                try:
                    await asyncio.to_thread(sync_all_due_connectors, settings)
                except Exception:  # noqa: BLE001 - keep the scheduler alive
                    logger.warning("connector_sync_failed", exc_info=True)
                await asyncio.sleep(max(30, settings.connector_sync_interval_seconds))

        scheduler_task = asyncio.create_task(_scheduler())

    try:
        yield
    finally:
        if scheduler_task is not None:
            scheduler_task.cancel()
            try:
                await scheduler_task
            except asyncio.CancelledError:
                pass


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# CORS so the Vite frontend can call the backend on localhost:5173
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_baseline_security_headers(request, call_next):  # noqa: ANN001
    """Add conservative browser-hardening headers for hosted deployments."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


@app.get("/health", include_in_schema=False)
async def health() -> dict[str, str]:
    return {"status": "ok", "timestamp_utc": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}


@app.get("/healthz", include_in_schema=False)
async def healthz() -> dict[str, str]:
    return {"status": "ok", "ts_utc": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}


@app.get("/", include_in_schema=False, response_model=None)
async def root():
    """Serve the console in the packaged build, otherwise describe the API."""
    index = settings.frontend_dist / "index.html"
    if index.is_file():
        return FileResponse(index)
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
    }


# Include API routes
from app.api.routes import router as api_router  # noqa: E402, F401
from app.api.auth_routes import router as auth_router  # noqa: E402
from app.api.connector_routes import router as connector_router  # noqa: E402
from app.api.notification_routes import router as notification_router  # noqa: E402
from app.api.playbook_routes import router as playbook_router  # noqa: E402
from app.api.workflow_routes import router as workflow_router  # noqa: E402

app.include_router(api_router)
app.include_router(auth_router)
app.include_router(connector_router)
app.include_router(notification_router)
app.include_router(playbook_router)
app.include_router(workflow_router)


# ---------------------------------------------------------------------------
# Packaged desktop build: serve the compiled React single-page app from the
# same process so the whole console runs from one executable. In development
# the Vite dev server handles the UI instead, and this block stays inactive
# until `npm run build` has produced frontend/dist.
# ---------------------------------------------------------------------------
_FRONTEND_DIST = settings.frontend_dist
_INDEX_FILE = _FRONTEND_DIST / "index.html"

if _INDEX_FILE.is_file():
    _assets_dir = _FRONTEND_DIST / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=_assets_dir), name="static-assets")

    @app.get("/{full_path:path}", include_in_schema=False, response_model=None)
    async def spa_fallback(full_path: str) -> FileResponse:
        """Return real files when they exist, otherwise the SPA shell."""
        if full_path.startswith(("api/", "docs", "redoc", "openapi.json")):
            raise HTTPException(status_code=404, detail="Not found")

        dist_root = _FRONTEND_DIST.resolve()
        candidate = (_FRONTEND_DIST / full_path).resolve()
        if candidate.is_file() and candidate.is_relative_to(dist_root):
            return FileResponse(candidate)
        return FileResponse(_INDEX_FILE)