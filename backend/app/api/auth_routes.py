"""Authentication, user management, API keys, and audit log routes."""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.time import to_naive_utc, utcnow
from app.db.session import get_db
from app.models.tenant import ApiKey, AuditLog, Tenant, User
from app.schemas.platform import (
    ApiKeyCreate,
    ApiKeyCreated,
    ApiKeyOut,
    AuditOut,
    AuthStatus,
    LoginRequest,
    MeOut,
    RegisterRequest,
    TenantOut,
    TokenResponse,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.services.auth import (
    AuthContext,
    create_access_token,
    generate_api_key,
    get_auth_context,
    hash_password,
    record_audit,
    require_role,
    verify_password,
)
from app.services.playbooks import seed_starter_playbooks

router = APIRouter(prefix="/api/v1", tags=["Accounts & access"])


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
    return f"{base[:40]}-{secrets.token_hex(3)}"


def _local_user(ctx: AuthContext) -> UserOut:
    return UserOut(
        id=ctx.user_id or 0,
        email=ctx.email,
        name=ctx.name,
        role=ctx.role,
        is_active=True,
        tenant_id=ctx.tenant_id,
        created_at=datetime.now(timezone.utc),
        last_login_at=None,
    )


def _local_tenant(db: Session, tenant_id: str) -> Tenant:
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        tenant = Tenant(id=tenant_id, name="Local workspace", slug=tenant_id, plan="local")
        db.add(tenant)
        db.commit()
    return tenant


@router.get("/auth/status", response_model=AuthStatus, summary="Report whether login is required")
async def auth_status() -> Any:
    settings = get_settings()
    return AuthStatus(
        auth_required=settings.auth_enabled,
        signup_enabled=settings.allow_public_signup,
        local_mode=not settings.auth_enabled,
        app_version=settings.app_version,
        password_min_length=settings.password_min_length,
    )


@router.post("/auth/register", response_model=TokenResponse, summary="Create an organization and admin user")
async def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> Any:
    settings = get_settings()
    if not settings.auth_enabled:
        raise HTTPException(
            status_code=400,
            detail="Authentication is disabled in local mode (AUTH_ENABLED=false).",
        )
    if not settings.allow_public_signup:
        raise HTTPException(status_code=403, detail="Public signup is disabled")
    if len(payload.password) < settings.password_min_length:
        raise HTTPException(
            status_code=400,
            detail=f"Password must be at least {settings.password_min_length} characters",
        )
    email = payload.email.strip().lower()
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="An account with that email already exists")

    tenant = Tenant(
        id=uuid.uuid4().hex[:12],
        name=payload.organization.strip(),
        slug=_slugify(payload.organization),
        plan="standard",
    )
    db.add(tenant)
    db.flush()
    user = User(
        tenant_id=tenant.id,
        email=email,
        name=payload.name.strip() or email.split("@")[0],
        password_hash=hash_password(payload.password),
        role="admin",
        is_active=True,
        last_login_at=to_naive_utc(utcnow()),
    )
    db.add(user)
    seed_starter_playbooks(db, tenant.id)
    record_audit(db, tenant.id, email, "auth.register", tenant.id, {"organization": tenant.name})
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Organization or account already exists") from exc
    db.refresh(user)
    db.refresh(tenant)
    return TokenResponse(
        access_token=create_access_token(user, settings),
        user=UserOut.model_validate(user),
        tenant=TenantOut.model_validate(tenant),
    )


@router.post("/auth/login", response_model=TokenResponse, summary="Sign in with email and password")
async def login(payload: LoginRequest, db: Session = Depends(get_db)) -> Any:
    settings = get_settings()
    if not settings.auth_enabled:
        raise HTTPException(
            status_code=400,
            detail="Authentication is disabled in local mode (AUTH_ENABLED=false).",
        )
    user = db.execute(
        select(User).where(User.email == payload.email.strip().lower())
    ).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Account is inactive")
    tenant = db.get(Tenant, user.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=403, detail="Organization is inactive")
    user.last_login_at = to_naive_utc(utcnow())
    record_audit(db, user.tenant_id, user.email, "auth.login", user.email)
    db.add(user)
    db.commit()
    return TokenResponse(
        access_token=create_access_token(user, settings),
        user=UserOut.model_validate(user),
        tenant=TenantOut.model_validate(tenant),
    )


@router.get("/auth/me", response_model=MeOut, summary="Current user and organization")
async def me(
    ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)
) -> Any:
    tenant = _local_tenant(db, ctx.tenant_id)
    if ctx.user_id is not None:
        user = db.get(User, ctx.user_id)
        if user is None:
            raise HTTPException(status_code=401, detail="Account no longer exists")
        user_out = UserOut.model_validate(user)
    else:
        user_out = _local_user(ctx)
    return MeOut(
        auth_required=ctx.auth_required,
        user=user_out,
        tenant=TenantOut.model_validate(tenant),
    )


# ----------------------------------------------------------------------
# User management (admins)
# ----------------------------------------------------------------------


@router.get("/users", response_model=list[UserOut], summary="List users in the organization")
async def list_users(
    ctx: AuthContext = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> Any:
    rows = db.execute(
        select(User).where(User.tenant_id == ctx.tenant_id).order_by(User.created_at)
    ).scalars().all()
    return list(rows)


@router.post("/users", response_model=UserOut, summary="Create a user in the organization")
async def create_user(
    payload: UserCreate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    settings = get_settings()
    if len(payload.password) < settings.password_min_length:
        raise HTTPException(
            status_code=400,
            detail=f"Password must be at least {settings.password_min_length} characters",
        )
    email = payload.email.strip().lower()
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        raise HTTPException(status_code=409, detail="A user with that email already exists")
    user = User(
        tenant_id=ctx.tenant_id,
        email=email,
        name=payload.name.strip() or email.split("@")[0],
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    record_audit(db, ctx.tenant_id, ctx.email, "user.create", email, {"role": payload.role})
    db.commit()
    db.refresh(user)
    return user


@router.patch("/users/{user_id}", response_model=UserOut, summary="Update a user's role or status")
async def update_user(
    user_id: int,
    payload: UserUpdate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    user = db.get(User, user_id)
    if user is None or user.tenant_id != ctx.tenant_id:
        raise HTTPException(status_code=404, detail="User not found")
    would_remove_admin = (
        user.role == "admin"
        and user.is_active
        and ((payload.role is not None and payload.role != "admin") or payload.is_active is False)
    )
    if would_remove_admin:
        other_admins = db.execute(
            select(func.count(User.id)).where(
                User.tenant_id == ctx.tenant_id,
                User.role == "admin",
                User.is_active.is_(True),
                User.id != user.id,
            )
        ).scalar() or 0
        if other_admins == 0:
            raise HTTPException(status_code=400, detail="The organization needs at least one active admin")

    if payload.name is not None:
        user.name = payload.name.strip()
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        if payload.is_active is False and ctx.user_id == user.id:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")
        user.is_active = payload.is_active
    db.add(user)
    record_audit(
        db,
        ctx.tenant_id,
        ctx.email,
        "user.update",
        user.email,
        {"role": user.role, "is_active": user.is_active},
    )
    db.commit()
    db.refresh(user)
    return user


# ----------------------------------------------------------------------
# API keys
# ----------------------------------------------------------------------


@router.get("/api-keys", response_model=list[ApiKeyOut], summary="List API keys")
async def list_api_keys(
    ctx: AuthContext = Depends(require_role("admin")), db: Session = Depends(get_db)
) -> Any:
    rows = db.execute(
        select(ApiKey).where(ApiKey.tenant_id == ctx.tenant_id).order_by(ApiKey.created_at.desc())
    ).scalars().all()
    return list(rows)


@router.post("/api-keys", response_model=ApiKeyCreated, summary="Create an API key (shown once)")
async def create_api_key(
    payload: ApiKeyCreate,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    token, prefix, key_hash = generate_api_key()
    record = ApiKey(
        tenant_id=ctx.tenant_id,
        name=payload.name.strip(),
        prefix=prefix,
        key_hash=key_hash,
        role=payload.role,
        is_active=True,
        created_by=ctx.email,
    )
    db.add(record)
    record_audit(db, ctx.tenant_id, ctx.email, "api_key.create", prefix, {"role": payload.role})
    db.commit()
    db.refresh(record)
    return ApiKeyCreated(api_key=token, record=ApiKeyOut.model_validate(record))


@router.delete("/api-keys/{key_id}", response_model=ApiKeyOut, summary="Revoke an API key")
async def revoke_api_key(
    key_id: int,
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    record = db.get(ApiKey, key_id)
    if record is None or record.tenant_id != ctx.tenant_id:
        raise HTTPException(status_code=404, detail="API key not found")
    record.is_active = False
    record.revoked_at = to_naive_utc(utcnow())
    db.add(record)
    record_audit(db, ctx.tenant_id, ctx.email, "api_key.revoke", record.prefix)
    db.commit()
    db.refresh(record)
    return record


@router.get("/audit-log", response_model=list[AuditOut], summary="Recent administrative audit entries")
async def audit_log(
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> Any:
    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.tenant_id == ctx.tenant_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
    ).scalars().all()
    return list(rows)
