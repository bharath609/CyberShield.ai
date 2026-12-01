"""API routes package — currently a single module."""

from app.api.routes import router  # noqa: F401  (import for side effect of router definition)

__all__ = ["router"]