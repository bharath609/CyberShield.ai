"""Authentication, roles, API keys and tenant helpers.

Local mode (``AUTH_ENABLED=false``) behaves like the original single-user
console: every request runs as the local admin in the ``default`` tenant.
Hosted mode (``AUTH_ENABLED=true``) requires a bearer token or ``X-API-Key``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.time import utcnow
from app.db.session import get_db
from app.models.tenant import ApiKey, AuditLog, Tenant, User

ROLES = ("admin", "analyst", "viewer")
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}

_PBKDF2_ITERATIONS = 150_000


# ----------------------------------------------------------------------
# Password hashing (stdlib PBKDF2-HMAC-SHA256)
# ----------------------------------------------------------------------


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("password is required")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return (
        f"pbkdf2_sha256${_PBKDF2_ITERATIONS}$"
        f"{base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


# ----------------------------------------------------------------------
# HMAC-signed access tokens (JWT-shaped, no external dependency)
# ----------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def create_access_token(user: User, settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user.id),
        "tenant": user.tenant_id,
        "role": user.role,
        "email": user.email,
        "iat": now,
        "exp": now + settings.access_token_minutes * 60,
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = hmac.new(
        settings.auth_secret_value.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{_b64url(signature)}"


def decode_access_token(token: str, settings: Settings | None = None) -> dict:
    settings = settings or get_settings()
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}"
        expected = hmac.new(
            settings.auth_secret_value.encode("utf-8"),
            signing_input.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected, _b64url_decode(signature_b64)):
            raise ValueError("bad signature")
        payload = json.loads(_b64url_decode(payload_b64))
        if int(payload.get("exp", 0)) < int(time.time()):
            raise ValueError("expired")
        if not payload.get("sub") or not payload.get("tenant"):
            raise ValueError("incomplete")
        return payload
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


# ----------------------------------------------------------------------
# API keys
# ----------------------------------------------------------------------


def generate_api_key() -> tuple[str, str, str]:
    """Return ``(plaintext_token, prefix, sha256_hash)``. The token is shown once."""
    token = "csk_" + secrets.token_urlsafe(32)
    prefix = token[:12]
    return token, prefix, hash_api_key(token)


def hash_api_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_ingest_token() -> tuple[str, str, str]:
    token = "csi_" + secrets.token_urlsafe(32)
    return token, token[:12], hash_api_key(token)


# ----------------------------------------------------------------------
# Request context and role enforcement
# ----------------------------------------------------------------------


@dataclass
class AuthContext:
    tenant_id: str
    user_id: int | None
    email: str
    name: str
    role: str
    auth_required: bool

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def can_write(self) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK["analyst"]


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    settings = get_settings()

    if not settings.auth_enabled:
        return AuthContext(
            tenant_id="default",
            user_id=None,
            email="local@cybershield.local",
            name="Local analyst",
            role="admin",
            auth_required=False,
        )

    api_key = (request.headers.get("x-api-key") or "").strip()
    if api_key:
        record = db.execute(
            select(ApiKey).where(
                ApiKey.key_hash == hash_api_key(api_key), ApiKey.is_active.is_(True)
            )
        ).scalar_one_or_none()
        if record is None or record.revoked_at is not None:
            raise HTTPException(status_code=401, detail="Invalid API key")
        tenant = db.get(Tenant, record.tenant_id)
        if tenant is None or not tenant.is_active:
            raise HTTPException(status_code=403, detail="Organization is inactive")
        record.last_used_at = utcnow()
        try:
            db.commit()
        except Exception:  # noqa: BLE001 - usage timestamp is best effort
            db.rollback()
        return AuthContext(
            tenant_id=record.tenant_id,
            user_id=None,
            email=f"api-key:{record.prefix}",
            name=record.name,
            role=record.role if record.role in ROLES else "analyst",
            auth_required=True,
        )

    authorization = request.headers.get("authorization") or ""
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = decode_access_token(token.strip(), settings)
    try:
        user_id = int(claims["sub"])
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=401, detail="Invalid credentials") from exc
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="Account is inactive or missing")
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=403, detail="Organization is inactive")
    return AuthContext(
        tenant_id=user.tenant_id,
        user_id=user.id,
        email=user.email,
        name=user.name or user.email,
        role=user.role if user.role in ROLES else "viewer",
        auth_required=True,
    )


def require_role(*allowed: str) -> Callable[..., AuthContext]:
    """Dependency factory: in local mode all roles are allowed."""

    def dependency(context: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not context.auth_required:
            return context
        if context.role not in allowed:
            raise HTTPException(
                status_code=403,
                detail=f"Requires one of the following roles: {', '.join(allowed)}",
            )
        return context

    return dependency


# ----------------------------------------------------------------------
# Audit helper
# ----------------------------------------------------------------------


def record_audit(
    db: Session,
    tenant_id: str,
    actor: str,
    action: str,
    target: str | None = None,
    detail: dict | None = None,
) -> None:
    try:
        db.add(
            AuditLog(
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                target=target,
                detail=detail or {},
            )
        )
    except Exception:  # noqa: BLE001 - auditing must never break the request
        pass
