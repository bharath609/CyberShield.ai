"""Application configuration.

All runtime settings come from environment variables (optionally loaded from a
local ``.env`` file).  Nothing in this module requires a paid service: the
application is fully functional with every optional AI setting left empty.
"""

from __future__ import annotations

import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _app_dir() -> Path:
    """Writable directory for the database, logs, and a user-supplied ``.env``.

    In development this is the repository root. In the packaged desktop app it
    is the folder containing ``CyberShieldAI.exe`` so the app stays portable and
    keeps its data next to the executable.
    """
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    # backend/app/core/config.py -> backend/app/core -> backend/app -> backend -> repo root
    return Path(__file__).resolve().parents[3]


def _resource_dir() -> Path:
    """Read-only resources bundled into the desktop build (UI, demo data)."""
    bundle = getattr(sys, "_MEIPASS", None)
    return Path(bundle) if bundle else _app_dir()


APP_DIR = _app_dir()
RESOURCE_DIR = _resource_dir()
BASE_DIR = APP_DIR  # backwards-compatible alias


def default_database_url() -> str:
    """Return an absolute SQLite URL so the DB location never depends on the CWD."""
    return f"sqlite:///{(APP_DIR / 'data' / 'cybershield.db').as_posix()}"


def default_demo_data_path() -> Path:
    return RESOURCE_DIR / "data" / "synthetic_events.csv"


def default_frontend_dist() -> Path:
    return RESOURCE_DIR / "frontend" / "dist"


# Free, OpenAI-compatible providers. Leaving AI_BASE_URL and AI_MODEL empty
# resolves them from the selected preset, so switching provider is usually just
# AI_PROVIDER plus AI_API_KEY.
AI_PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "groq": {
        "label": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "model": "openai/gpt-oss-120b",
        "requires_key": True,
        "free_tier": "30 RPM · 1,000 requests/day · 200K tokens/day",
    },
    "cerebras": {
        "label": "Cerebras",
        "base_url": "https://api.cerebras.ai/v1",
        "model": "gpt-oss-120b",
        "requires_key": True,
        "free_tier": "Free tier; check the Cerebras console for current limits",
    },
    "openrouter": {
        "label": "OpenRouter",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "openrouter/free",
        "requires_key": True,
        "free_tier": "Free models via the openrouter/free router; limits vary",
    },
    "gemini": {
        "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "model": "gemini-2.5-flash-lite",
        "requires_key": True,
        "free_tier": "Generous free tier; free-tier prompts may be used to improve Google products",
    },
    "ollama": {
        "label": "Ollama (local)",
        "base_url": "http://localhost:11434/v1",
        "model": "llama3.2",
        "requires_key": False,
        "free_tier": "Fully local; no key and no network egress",
    },
    "custom": {
        "label": "Custom OpenAI-compatible",
        "base_url": "",
        "model": "",
        "requires_key": True,
        "free_tier": None,
    },
}

# Backwards-compatible aliases for earlier configuration names.
AI_PROVIDER_ALIASES: dict[str, str] = {
    "openai": "custom",
    "openai_compatible": "custom",
    "local": "ollama",
}


class Settings(BaseSettings):
    """Typed application settings.

    Environment variable names are case-insensitive (e.g. ``UPLOAD_MAX_ROWS``).
    """

    model_config = SettingsConfigDict(
        env_file=(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Application -----------------------------------------------------
    app_name: str = "CyberShield AI"
    app_version: str = "1.1.0"
    environment: str = "local"
    api_prefix: str = "/api/v1"
    log_level: str = "INFO"
    docs_enabled: bool = True

    # --- Persistence -----------------------------------------------------
    database_url: str = Field(default_factory=default_database_url)

    # --- Ingestion limits ------------------------------------------------
    upload_max_bytes: int = 2_000_000
    upload_max_rows: int = 10_000
    max_metadata_keys: int = 20
    max_metadata_value_length: int = 512
    demo_data_path: Path = Field(default_factory=default_demo_data_path)
    # Compiled React bundle served by the desktop build. Override with
    # FRONTEND_DIST when testing a production build from a source checkout.
    frontend_dist: Path = Field(default_factory=default_frontend_dist)

    # --- Detection thresholds (illustrative demo values) -----------------
    auth_001_threshold: int = 10
    auth_001_window_minutes: int = 5
    auth_002_account_threshold: int = 5
    auth_002_window_minutes: int = 5
    auth_003_failure_threshold: int = 5
    auth_003_window_minutes: int = 5
    auth_003_lookahead_minutes: int = 10

    # --- AI-era identity and AI-agent rules ------------------------------
    auth_004_denied_threshold: int = 5
    auth_004_window_minutes: int = 10
    auth_004_approval_lookahead_minutes: int = 10
    auth_005_max_minutes: int = 60
    access_003_threshold: int = 5
    access_003_window_minutes: int = 10
    ai_001_threshold: int = 3
    ai_001_window_minutes: int = 10

    # --- Access rules ----------------------------------------------------
    maintenance_start_hour: int = 2
    maintenance_end_hour: int = 4
    sensitive_resources: str = "finance-share,hr-records,prod-secrets"
    resource_allowlist_json: str = (
        '{"finance-share": ["demo_finance"], '
        '"hr-records": ["demo_hr"], '
        '"prod-secrets": ["demo_admin"]}'
    )

    # --- Correlation -----------------------------------------------------
    correlation_window_minutes: int = 60

    # --- CORS ------------------------------------------------------------
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Authentication and multi-tenancy --------------------------------
    # Local desktop mode keeps auth off so the single-user console works out
    # of the box. Hosted deployments must set AUTH_ENABLED=true.
    auth_enabled: bool = False
    auth_secret: SecretStr = SecretStr("local-dev-insecure-secret-change-me")
    access_token_minutes: int = 480
    allow_public_signup: bool = True
    password_min_length: int = 8

    # --- Live log connectors ---------------------------------------------
    connector_sync_enabled: bool = False
    connector_sync_interval_seconds: int = 300
    connector_http_timeout_seconds: float = 20.0
    connector_max_events_per_sync: int = 500

    # --- Response playbooks ----------------------------------------------
    playbooks_enabled: bool = True
    # Dry-run is the safe default: containment actions are recorded as
    # "simulated" until an operator explicitly sets RESPONSE_DRY_RUN=false.
    response_dry_run: bool = True
    # When live, identity/network actions are forwarded to this webhook
    # (your SOAR / automation endpoint) with a signed JSON payload.
    response_webhook_url: str = ""

    # --- Alerts ----------------------------------------------------------
    notifications_enabled: bool = True
    notification_min_severity: str = "high"
    # Optional public URL used to build clickable links in alert messages.
    public_base_url: str = ""

    # --- Optional AI explainer -------------------------------------------
    # Off by default: the app is fully functional and deterministic without it.
    # Provider presets resolve AI_BASE_URL/AI_MODEL when those are left blank.
    ai_enabled: bool = False
    ai_provider: str = "groq"
    ai_base_url: str = ""
    ai_model: str = ""
    ai_api_key: SecretStr | None = None
    ai_timeout_seconds: float = 30.0
    ai_max_evidence_events: int = 25
    ai_temperature: float = 0.2
    ai_max_output_tokens: int = 700
    ai_json_mode: bool = True
    # Groq's gpt-oss models support low/medium/high reasoning effort. "low"
    # keeps latency and free-tier token use down for this short task.
    ai_reasoning_effort: str = "low"

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------
    @field_validator("api_prefix")
    @classmethod
    def _prefix_must_start_with_slash(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("api_prefix must start with '/'")
        return value.rstrip("/") or "/api/v1"

    @field_validator("auth_001_threshold", "auth_002_account_threshold",
                     "auth_003_failure_threshold", "auth_004_denied_threshold",
                     "auth_005_max_minutes", "access_003_threshold",
                     "ai_001_threshold", "upload_max_rows",
                     "upload_max_bytes", "correlation_window_minutes",
                     "ai_max_evidence_events", "ai_max_output_tokens")
    @classmethod
    def _positive(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("must be a positive integer")
        return value

    @field_validator("ai_timeout_seconds", "connector_http_timeout_seconds")
    @classmethod
    def _positive_timeout(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("timeout must be positive")
        return value

    @field_validator(
        "access_token_minutes",
        "password_min_length",
        "connector_sync_interval_seconds",
        "connector_max_events_per_sync",
    )
    @classmethod
    def _positive_security_int(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("must be a positive integer")
        return value

    @field_validator("notification_min_severity")
    @classmethod
    def _valid_notification_severity(cls, value: str) -> str:
        normalized = (value or "high").strip().lower()
        if normalized not in {"low", "medium", "high"}:
            raise ValueError("notification_min_severity must be low, medium, or high")
        return normalized

    @field_validator("ai_temperature")
    @classmethod
    def _valid_temperature(cls, value: float) -> float:
        if not 0 <= value <= 2:
            raise ValueError("ai_temperature must be between 0 and 2")
        return value

    @field_validator("ai_provider")
    @classmethod
    def _normalize_provider(cls, value: str) -> str:
        return (value or "groq").strip().lower()

    @field_validator("ai_reasoning_effort")
    @classmethod
    def _valid_reasoning_effort(cls, value: str) -> str:
        normalized = (value or "").strip().lower()
        if normalized not in {"", "low", "medium", "high"}:
            raise ValueError("ai_reasoning_effort must be low, medium, high, or empty")
        return normalized

    @field_validator("maintenance_start_hour", "maintenance_end_hour")
    @classmethod
    def _valid_hour(cls, value: int) -> int:
        if not 0 <= value <= 24:
            raise ValueError("hour must be between 0 and 24")
        return value

    @field_validator("resource_allowlist_json")
    @classmethod
    def _valid_allowlist(cls, value: str) -> str:
        parsed = json.loads(value or "{}")
        if not isinstance(parsed, dict):
            raise ValueError("resource_allowlist_json must be a JSON object")
        for resource, accounts in parsed.items():
            if not isinstance(resource, str) or not isinstance(accounts, list):
                raise ValueError(
                    "resource_allowlist_json must map resource names to lists of accounts"
                )
        return value

    # ------------------------------------------------------------------
    # Derived helpers
    # ------------------------------------------------------------------
    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def sensitive_resource_list(self) -> list[str]:
        return [item.strip() for item in self.sensitive_resources.split(",") if item.strip()]

    @property
    def resource_allowlist(self) -> dict[str, list[str]]:
        parsed: dict[str, list[str]] = json.loads(self.resource_allowlist_json or "{}")
        return {key: [str(account) for account in value] for key, value in parsed.items()}

    @property
    def ai_provider_key(self) -> str:
        """Return the canonical provider preset key (``custom`` if unknown)."""
        raw = (self.ai_provider or "").strip().lower()
        raw = AI_PROVIDER_ALIASES.get(raw, raw)
        return raw if raw in AI_PROVIDER_PRESETS else "custom"

    @property
    def ai_preset(self) -> dict[str, Any]:
        return AI_PROVIDER_PRESETS[self.ai_provider_key]

    @property
    def resolved_ai_base_url(self) -> str:
        value = (self.ai_base_url or str(self.ai_preset.get("base_url") or "")).strip()
        return value.rstrip("/")

    @property
    def resolved_ai_model(self) -> str:
        return (self.ai_model or str(self.ai_preset.get("model") or "")).strip()

    @property
    def ai_requires_api_key(self) -> bool:
        return bool(self.ai_preset.get("requires_key", True))

    @property
    def ai_api_key_present(self) -> bool:
        return self.ai_api_key is not None and bool(self.ai_api_key.get_secret_value().strip())

    @property
    def auth_secret_value(self) -> str:
        return self.auth_secret.get_secret_value()

    @property
    def auth_secret_is_default(self) -> bool:
        return self.auth_secret_value == "local-dev-insecure-secret-change-me"

    @property
    def ai_is_configured(self) -> bool:
        """True only when the optional explainer has everything it needs.

        Local Ollama needs no key. Remote presets require an API key. Detection
        never depends on this property.
        """
        if not self.ai_enabled:
            return False
        if not self.resolved_ai_base_url or not self.resolved_ai_model:
            return False
        return self.ai_api_key_present or not self.ai_requires_api_key


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide settings singleton."""
    return Settings()
