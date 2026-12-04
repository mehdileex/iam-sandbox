"""Authentication lifecycle endpoints."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..deps import Principal, current_principal, current_user, require_iam_admin
from ..emails import send_activation_email, send_password_reset_email
from ..models import OneTimeToken, RefreshToken, ServiceAccount, Tenant, User
from ..runtime import access_ttl, get_runtime_config, refresh_ttl, update_runtime_config
from ..schemas import (
    ActivateRequest,
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    ResetPasswordRequest,
    RuntimeConfigPatch,
    ServiceAccountTokenRequest,
    ServiceAccountTokenResponse,
    TokenResponse,
    UserBrief,
)
from ..security import (
    decode_access_token,
    generate_opaque_token,
    hash_password,
    issue_access_token,
    jwks,
    public_key_pem,
    sha256_hex,
    validate_password_strength,
    verify_password,
)

router = APIRouter(tags=["auth"])
s = get_settings()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _user_brief(user: User) -> UserBrief:
    return UserBrief(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        tenant_id=user.tenant_id,
        kind=user.kind,
        status=user.status,
        profile_id=user.profile_id,
        profile_slug=user.profile.slug,
        profile_name=user.profile.name,
        roles=user.roles,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


def _find_tenant(db: Session, slug: str | None) -> Tenant:
    tenant = db.query(Tenant).filter_by(slug=slug or s.ir_tenant_slug).first()
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found")
    return tenant


def _issue_pair(db: Session, user: User) -> tuple[str, str, int]:
    access, expires_in, _ = issue_access_token(
        subject=user.id,
        tenant_id=user.tenant_id,
        kind="backoffice_user",
        roles=user.roles,
        email=user.email,
        name=user.full_name,
        profile=user.profile.slug,
        ttl_seconds=access_ttl(),
    )
    refresh = generate_opaque_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=generate_opaque_token(16),
            token_hash=sha256_hex(refresh),
            expires_at=_utcnow() + timedelta(seconds=refresh_ttl()),
        )
    )
    return access, refresh, expires_in


@router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    tenant = _find_tenant(db, payload.tenant)
    email = payload.email.lower()
    user = db.query(User).filter_by(tenant_id=tenant.id, email=email).first()
    # constant-ish failure path: do not reveal whether email exists
    if user is None or user.kind != "backoffice" or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials", headers={"WWW-Authenticate": "Bearer"})
    if user.status == "disabled":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="user_disabled")
    if user.status != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="account_not_activated")
    user.last_login_at = _utcnow()
    access, refresh, expires_in = _issue_pair(db, user)
    db.commit()
    return TokenResponse(access_token=access, refresh_token=refresh, expires_in=expires_in, user=_user_brief(user))


@router.post("/auth/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    token_hash = sha256_hex(payload.refresh_token)
    rt = db.query(RefreshToken).filter_by(token_hash=token_hash).first()
    now = _utcnow()
    if rt is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid refresh token")
    if rt.revoked_at is not None:
        # reuse of an already-rotated/revoked token is rejected
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh token revoked (reuse detected)")
    if _aware(rt.expires_at) < now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh token expired")
    user = db.get(User, rt.user_id)
    if user is None or user.status != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="user not active")
    # rotate
    rt.revoked_at = now
    new_refresh = generate_opaque_token()
    new = RefreshToken(
        user_id=user.id,
        family_id=rt.family_id,
        token_hash=sha256_hex(new_refresh),
        expires_at=now + timedelta(seconds=refresh_ttl()),
    )
    db.add(new)
    db.flush()
    rt.replaced_by = new.id
    access, expires_in, _ = issue_access_token(
        subject=user.id,
        tenant_id=user.tenant_id,
        kind="backoffice_user",
        roles=user.roles,
        email=user.email,
        name=user.full_name,
        profile=user.profile.slug,
        ttl_seconds=access_ttl(),
    )
    db.commit()
    return TokenResponse(access_token=access, refresh_token=new_refresh, expires_in=expires_in, user=_user_brief(user))


@router.post("/auth/logout")
def logout(payload: LogoutRequest, db: Session = Depends(get_db)) -> dict:
    token_hash = sha256_hex(payload.refresh_token)
    rt = db.query(RefreshToken).filter_by(token_hash=token_hash).first()
    revoked = False
    if rt is not None and rt.revoked_at is None:
        rt.revoked_at = _utcnow()
        db.commit()
        revoked = True
    return {"revoked": revoked, "message": "logout complete; refresh token revoked"}


@router.post("/auth/logout-all")
def logout_all(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    count = 0
    for t in db.query(RefreshToken).filter_by(user_id=user.id, revoked_at=None).all():
        t.revoked_at = _utcnow()
        count += 1
    db.commit()
    return {"revoked": count}


@router.get("/auth/me", response_model=UserBrief)
def me(user: User = Depends(current_user)) -> UserBrief:
    return _user_brief(user)


@router.post("/auth/forgot-password")
async def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)) -> dict:
    tenant = _find_tenant(db, payload.tenant)
    email = payload.email.lower()
    user = db.query(User).filter_by(tenant_id=tenant.id, email=email).first()
    if user is not None and user.status != "disabled":
        token = generate_opaque_token()
        db.add(
            OneTimeToken(
                user_id=user.id,
                kind="password_reset",
                token_hash=sha256_hex(token),
                expires_at=_utcnow() + timedelta(seconds=s.reset_token_ttl_seconds),
            )
        )
        db.commit()
        reset_url = f"{s.public_base_url}{s.reset_path}?token={token}"
        await send_password_reset_email(user.email, user.full_name, reset_url)
    # never reveal whether the email exists
    return {"message": "if the account exists, a password reset email has been sent (check Mailpit)"}


@router.post("/auth/reset-password")
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)) -> dict:
    validate_password_strength(payload.new_password)
    ott = db.query(OneTimeToken).filter_by(token_hash=sha256_hex(payload.token), kind="password_reset").first()
    if ott is None or ott.used_at is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid or already used token")
    if _aware(ott.expires_at) < _utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="token expired")
    user = db.get(User, ott.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid token")
    user.password_hash = hash_password(payload.new_password)
    user.updated_at = _utcnow()
    ott.used_at = _utcnow()
    # revoke all refresh tokens on password change
    for t in db.query(RefreshToken).filter_by(user_id=user.id, revoked_at=None).all():
        t.revoked_at = _utcnow()
    db.commit()
    return {"message": "password reset complete; all sessions revoked"}


@router.post("/auth/activate")
def activate(payload: ActivateRequest, db: Session = Depends(get_db)) -> dict:
    ott = db.query(OneTimeToken).filter_by(token_hash=sha256_hex(payload.token), kind="activation").first()
    if ott is None or ott.used_at is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid or already used activation token")
    if _aware(ott.expires_at) < _utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="activation token expired")
    user = db.get(User, ott.user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid token")
    if payload.password:
        validate_password_strength(payload.password)
        user.password_hash = hash_password(payload.password)
    if not user.password_hash:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="a password is required for first connection")
    if payload.full_name:
        user.full_name = payload.full_name
    user.status = "active"
    user.activated_at = _utcnow()
    ott.used_at = _utcnow()
    db.commit()
    return {"message": "account activated", "status": user.status, "email": user.email}


# first connection is an alias of activation
router.add_api_route("/auth/first-connection", activate, methods=["POST"], name="first_connection")


@router.post("/auth/service-accounts/token", response_model=ServiceAccountTokenResponse, tags=["service-accounts"])
def service_account_token(payload: ServiceAccountTokenRequest, db: Session = Depends(get_db)) -> ServiceAccountTokenResponse:
    sa = db.query(ServiceAccount).filter_by(client_id=payload.client_id).first()
    if sa is None or not sa.active or not verify_password(payload.client_secret, sa.secret_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid service account credentials", headers={"WWW-Authenticate": "Bearer"})
    scopes = json.loads(sa.scopes or "[]")
    token, expires_in, _ = issue_access_token(
        subject=sa.id,
        tenant_id=sa.tenant_id,
        kind="service_account",
        roles=scopes,
        scope=scopes,
        name=sa.name,
        extra_claims={"client_id": sa.client_id},
        ttl_seconds=access_ttl(),
    )
    sa.last_used_at = _utcnow()
    db.commit()
    return ServiceAccountTokenResponse(access_token=token, expires_in=expires_in, scope=" ".join(scopes))


@router.get("/.well-known/jwks.json", tags=["keys"])
def well_known_jwks() -> dict:
    return jwks()


@router.get("/auth/jwks", tags=["keys"])
def auth_jwks() -> dict:
    return jwks()


@router.get("/auth/public-key", tags=["keys"])
def auth_public_key() -> dict:
    return {"kid": s.key_id, "alg": "RS256", "public_key_pem": public_key_pem()}


@router.get("/auth/token/introspect", tags=["keys"])
def introspect(request: Request, principal: Principal = Depends(current_principal)) -> dict:
    return {"active": True, "claims": principal.claims}


@router.get("/auth/config", tags=["keys"])
def read_config(_: Principal = Depends(require_iam_admin)) -> dict:
    return get_runtime_config()


@router.put("/auth/config", tags=["keys"])
def write_config(patch: RuntimeConfigPatch, _: Principal = Depends(require_iam_admin)) -> dict:
    return update_runtime_config(patch.model_dump(exclude_none=True))


# keep flake quiet
_ = decode_access_token
