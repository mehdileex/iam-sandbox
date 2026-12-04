"""IAM administration: tenants, roles, profiles, users, service accounts.

IAM is the source of truth for Backoffice identities and roles.
Roles are inherited from profiles; they are never assigned directly to users.
Business application accounts remain outside IAM.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..deps import Principal, require_iam_admin, require_scope
from ..emails import send_activation_email
from ..models import APTITUDES, OneTimeToken, Profile, Role, ServiceAccount, Tenant, User
from ..schemas import (
    ProfileAssign,
    ProfileCreate,
    ProfileOut,
    ProfileRolesUpdate,
    ProfileUpdate,
    RoleCreate,
    RoleOut,
    RoleUpdate,
    ServiceAccountCreate,
    ServiceAccountCreated,
    ServiceAccountOut,
    ServiceAccountUpdate,
    TenantCreate,
    TenantOut,
    TenantUpdate,
    UserBrief,
    UserCreate,
    UserUpdate,
)
from ..security import generate_opaque_token, hash_password, sha256_hex, validate_password_strength

router = APIRouter(prefix="/iam", tags=["iam-admin"])
s = get_settings()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------- helpers ----------

def _tenant_or_404(db: Session, slug_or_id: str | None) -> Tenant:
    slug_or_id = slug_or_id or s.ir_tenant_slug
    tenant = db.query(Tenant).filter((Tenant.slug == slug_or_id) | (Tenant.id == slug_or_id)).first()
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="tenant not found")
    return tenant


def _profile_or_404(db: Session, profile_ref: str, tenant_id: str | None = None) -> Profile:
    q = db.query(Profile).filter((Profile.id == profile_ref) | (Profile.slug == profile_ref))
    if tenant_id:
        q = q.filter(Profile.tenant_id == tenant_id)
    profile = q.first()
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="profile not found")
    return profile


def _user_or_404(db: Session, user_id: str) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")
    return user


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


def _profile_out(profile: Profile, user_count: int | None = None) -> ProfileOut:
    return ProfileOut(
        id=profile.id,
        tenant_id=profile.tenant_id,
        slug=profile.slug,
        name=profile.name,
        description=profile.description,
        roles=sorted(r.name for r in profile.roles),
        user_count=user_count if user_count is not None else len(profile.users),
        created_at=profile.created_at,
        updated_at=profile.updated_at,
    )


def _sa_out(sa: ServiceAccount) -> ServiceAccountOut:
    return ServiceAccountOut(
        id=sa.id,
        tenant_id=sa.tenant_id,
        name=sa.name,
        client_id=sa.client_id,
        kind=sa.kind,
        scopes=json.loads(sa.scopes or "[]"),
        active=sa.active,
        created_at=sa.created_at,
        last_used_at=sa.last_used_at,
    )


async def _send_activation(db: Session, user: User) -> None:
    # invalidate previous unused activation tokens
    for t in db.query(OneTimeToken).filter_by(user_id=user.id, kind="activation", used_at=None).all():
        t.used_at = _utcnow()
    token = generate_opaque_token()
    db.add(
        OneTimeToken(
            user_id=user.id,
            kind="activation",
            token_hash=sha256_hex(token),
            expires_at=_utcnow() + timedelta(seconds=s.activation_token_ttl_seconds),
        )
    )
    db.commit()
    activation_url = f"{s.public_base_url}{s.activation_path}?token={token}"
    await send_activation_email(user.email, user.full_name, activation_url)


# ---------- aptitudes ----------

@router.get("/aptitudes")
def list_aptitudes(_: Principal = Depends(require_iam_admin)) -> dict:
    return {"aptitudes": APTITUDES}


# ---------- tenants ----------

@router.get("/tenants", response_model=list[TenantOut])
def list_tenants(db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> list[TenantOut]:
    return [TenantOut(id=t.id, slug=t.slug, name=t.name, kind=t.kind, created_at=t.created_at) for t in db.query(Tenant).order_by(Tenant.slug).all()]


@router.post("/tenants", response_model=TenantOut, status_code=201)
def create_tenant(payload: TenantCreate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> TenantOut:
    if db.query(Tenant).filter_by(slug=payload.slug).first():
        raise HTTPException(status_code=409, detail="tenant slug already exists")
    t = Tenant(slug=payload.slug, name=payload.name, kind=payload.kind)
    db.add(t)
    db.commit()
    db.refresh(t)
    return TenantOut(id=t.id, slug=t.slug, name=t.name, kind=t.kind, created_at=t.created_at)


@router.patch("/tenants/{tenant_id}", response_model=TenantOut)
def update_tenant(tenant_id: str, payload: TenantUpdate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> TenantOut:
    t = db.get(Tenant, tenant_id)
    if t is None:
        raise HTTPException(status_code=404, detail="tenant not found")
    if payload.name is not None:
        t.name = payload.name
    if payload.kind is not None:
        t.kind = payload.kind
    db.commit()
    db.refresh(t)
    return TenantOut(id=t.id, slug=t.slug, name=t.name, kind=t.kind, created_at=t.created_at)


# ---------- roles ----------

@router.get("/roles", response_model=list[RoleOut])
def list_roles(db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> list[RoleOut]:
    return [RoleOut(id=r.id, name=r.name, label=r.label, description=r.description, is_aptitude=r.is_aptitude) for r in db.query(Role).order_by(Role.name).all()]


@router.post("/roles", response_model=RoleOut, status_code=201)
def create_role(payload: RoleCreate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> RoleOut:
    if db.query(Role).filter_by(name=payload.name).first():
        raise HTTPException(status_code=409, detail="role already exists")
    r = Role(name=payload.name, label=payload.label, description=payload.description, is_aptitude=payload.is_aptitude)
    db.add(r)
    db.commit()
    db.refresh(r)
    return RoleOut(id=r.id, name=r.name, label=r.label, description=r.description, is_aptitude=r.is_aptitude)


@router.patch("/roles/{role_id}", response_model=RoleOut)
def update_role(role_id: str, payload: RoleUpdate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> RoleOut:
    r = db.get(Role, role_id)
    if r is None:
        raise HTTPException(status_code=404, detail="role not found")
    if payload.label is not None:
        r.label = payload.label
    if payload.description is not None:
        r.description = payload.description
    if payload.is_aptitude is not None:
        r.is_aptitude = payload.is_aptitude
    db.commit()
    db.refresh(r)
    return RoleOut(id=r.id, name=r.name, label=r.label, description=r.description, is_aptitude=r.is_aptitude)


@router.delete("/roles/{role_id}")
def delete_role(role_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> dict:
    r = db.get(Role, role_id)
    if r is None:
        raise HTTPException(status_code=404, detail="role not found")
    if r.profiles:
        raise HTTPException(status_code=409, detail="role is still referenced by profiles")
    db.delete(r)
    db.commit()
    return {"deleted": role_id}


# ---------- profiles ----------

@router.get("/profiles", response_model=list[ProfileOut])
def list_profiles(db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> list[ProfileOut]:
    return [_profile_out(p) for p in db.query(Profile).order_by(Profile.slug).all()]


@router.post("/profiles", response_model=ProfileOut, status_code=201)
def create_profile(payload: ProfileCreate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ProfileOut:
    tenant = _tenant_or_404(db, payload.tenant)
    if db.query(Profile).filter_by(tenant_id=tenant.id, slug=payload.slug).first():
        raise HTTPException(status_code=409, detail="profile slug already exists in tenant")
    p = Profile(tenant_id=tenant.id, slug=payload.slug, name=payload.name, description=payload.description)
    db.add(p)
    db.flush()
    for rn in payload.roles:
        role = db.query(Role).filter_by(name=rn).first()
        if role is None:
            raise HTTPException(status_code=422, detail=f"unknown role '{rn}'")
        p.roles.append(role)
    db.commit()
    db.refresh(p)
    return _profile_out(p)


@router.get("/profiles/{profile_id}", response_model=ProfileOut)
def get_profile(profile_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ProfileOut:
    return _profile_out(_profile_or_404(db, profile_id))


@router.patch("/profiles/{profile_id}", response_model=ProfileOut)
def update_profile(profile_id: str, payload: ProfileUpdate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ProfileOut:
    p = _profile_or_404(db, profile_id)
    if payload.name is not None:
        p.name = payload.name
    if payload.description is not None:
        p.description = payload.description
    db.commit()
    db.refresh(p)
    return _profile_out(p)


@router.put("/profiles/{profile_id}/roles", response_model=ProfileOut)
def set_profile_roles(profile_id: str, payload: ProfileRolesUpdate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ProfileOut:
    """Replace the profile's role set. Role propagation flows to every user on this profile.

    IAM does NOT know about TTT business assignments; TTT must block aptitude removal
    if business assignments reference it (TTT-430 rule: endpoint authorization in TTT).
    """
    p = _profile_or_404(db, profile_id)
    roles = []
    for rn in payload.roles:
        role = db.query(Role).filter_by(name=rn).first()
        if role is None:
            raise HTTPException(status_code=422, detail=f"unknown role '{rn}'")
        roles.append(role)
    p.roles = roles
    db.commit()
    db.refresh(p)
    return _profile_out(p)


@router.get("/profiles/{profile_id}/roles", response_model=list[str])
def get_profile_roles(profile_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> list[str]:
    p = _profile_or_404(db, profile_id)
    return sorted(r.name for r in p.roles)


# ---------- users ----------

@router.get("/users", response_model=list[UserBrief])
def list_users(
    db: Session = Depends(get_db),
    _: Principal = Depends(require_iam_admin),
    tenant: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    role: str | None = None,
    aptitude: str | None = None,
    q: str | None = None,
) -> list[UserBrief]:
    query = db.query(User).filter(User.kind == "backoffice")
    if tenant:
        t = _tenant_or_404(db, tenant)
        query = query.filter(User.tenant_id == t.id)
    if status_filter:
        query = query.filter(User.status == status_filter)
    if q:
        like = f"%{q.lower()}%"
        query = query.filter((User.email.ilike(like)) | (User.full_name.ilike(like)))
    users = query.order_by(User.email).all()
    out = [_user_brief(u) for u in users]
    if role:
        out = [u for u in out if role in u.roles]
    if aptitude:
        out = [u for u in out if aptitude in u.roles]
    return out


@router.post("/users", response_model=UserBrief, status_code=201)
async def create_user(payload: UserCreate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    tenant = _tenant_or_404(db, payload.tenant)
    profile = _profile_or_404(db, payload.profile, tenant.id)
    email = payload.email.lower()
    if db.query(User).filter_by(tenant_id=tenant.id, email=email).first():
        raise HTTPException(status_code=409, detail="user already exists in tenant")
    if payload.password:
        validate_password_strength(payload.password)
    if payload.status not in ("pending_activation", "active"):
        raise HTTPException(status_code=422, detail="status must be pending_activation or active")
    if payload.status == "active" and not payload.password:
        raise HTTPException(status_code=422, detail="active users require a password; use pending_activation for first connection")
    user = User(
        tenant_id=tenant.id,
        email=email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password) if payload.password else None,
        kind="backoffice",
        status=payload.status,
        profile_id=profile.id,
        activated_at=_utcnow() if payload.status == "active" else None,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    if payload.status == "pending_activation" and payload.send_activation_email:
        await _send_activation(db, user)
    return _user_brief(user)


@router.get("/users/by-role/{role}", response_model=list[UserBrief])
def users_by_role(
    role: str,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_scope("iam:users:read")),
    tenant: str | None = None,
) -> list[UserBrief]:
    """Authorized service accounts can retrieve users by role."""
    return _users_by_role(db, role, tenant)


@router.get("/users/by-aptitude/{aptitude}", response_model=list[UserBrief])
def users_by_aptitude(
    aptitude: str,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_scope("users:read-by-aptitude")),
    tenant: str | None = None,
) -> list[UserBrief]:
    """Authorized service accounts can retrieve users by aptitude (TTT-430).

    IAM returns identities + roles; TTT decides what to do with them.
    """
    return _users_by_role(db, aptitude, tenant)


def _canon_role(name: str) -> str:
    return name.strip().lower().replace("-", "_").replace(" ", "_")


def _users_by_role(db: Session, role: str, tenant: str | None) -> list[UserBrief]:
    query = db.query(User).filter(User.kind == "backoffice", User.status == "active")
    if tenant:
        t = _tenant_or_404(db, tenant)
        query = query.filter(User.tenant_id == t.id)
    wanted = _canon_role(role)
    out = [_user_brief(u) for u in query.all()]
    return [u for u in out if any(_canon_role(r) == wanted for r in u.roles)]


@router.get("/users/{user_id}", response_model=UserBrief)
def get_user(user_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    return _user_brief(_user_or_404(db, user_id))


@router.get("/users/{user_id}/roles", response_model=list[str])
def get_user_roles(user_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> list[str]:
    return _user_or_404(db, user_id).roles


@router.patch("/users/{user_id}", response_model=UserBrief)
def update_user(user_id: str, payload: UserUpdate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    user = _user_or_404(db, user_id)
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.email is not None:
        email = payload.email.lower()
        clash = db.query(User).filter(User.tenant_id == user.tenant_id, User.email == email, User.id != user.id).first()
        if clash:
            raise HTTPException(status_code=409, detail="email already used in tenant")
        user.email = email
    if payload.password is not None:
        validate_password_strength(payload.password)
        user.password_hash = hash_password(payload.password)
    user.updated_at = _utcnow()
    db.commit()
    db.refresh(user)
    return _user_brief(user)


@router.post("/users/{user_id}/deactivate", response_model=UserBrief)
def deactivate_user(user_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    user = _user_or_404(db, user_id)
    user.status = "disabled"
    user.updated_at = _utcnow()
    db.commit()
    db.refresh(user)
    return _user_brief(user)


@router.post("/users/{user_id}/activate", response_model=UserBrief)
def reactivate_user(user_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    user = _user_or_404(db, user_id)
    if user.status == "disabled":
        user.status = "active" if user.password_hash else "pending_activation"
        user.updated_at = _utcnow()
        db.commit()
        db.refresh(user)
    return _user_brief(user)


@router.post("/users/{user_id}/send-activation", response_model=UserBrief)
async def resend_activation(user_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    user = _user_or_404(db, user_id)
    await _send_activation(db, user)
    return _user_brief(user)


@router.put("/users/{user_id}/profile", response_model=UserBrief)
def assign_profile(user_id: str, payload: ProfileAssign, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> UserBrief:
    """Set the user's single IAM profile; roles are inherited from it."""
    user = _user_or_404(db, user_id)
    profile = _profile_or_404(db, payload.profile, user.tenant_id)
    user.profile_id = profile.id
    user.updated_at = _utcnow()
    db.commit()
    db.refresh(user)
    return _user_brief(user)


# ---------- service accounts ----------

@router.get("/service-accounts", response_model=list[ServiceAccountOut])
def list_service_accounts(db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> list[ServiceAccountOut]:
    return [_sa_out(sa) for sa in db.query(ServiceAccount).order_by(ServiceAccount.client_id).all()]


@router.post("/service-accounts", response_model=ServiceAccountCreated, status_code=201)
def create_service_account(payload: ServiceAccountCreate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ServiceAccountCreated:
    tenant = _tenant_or_404(db, payload.tenant)
    client_id = payload.client_id or f"sa-{generate_opaque_token(8)}"
    if db.query(ServiceAccount).filter_by(client_id=client_id).first():
        raise HTTPException(status_code=409, detail="client_id already exists")
    secret = generate_opaque_token(24)
    sa = ServiceAccount(
        tenant_id=tenant.id,
        name=payload.name,
        client_id=client_id,
        secret_hash=hash_password(secret),
        scopes=json.dumps(payload.scopes),
        active=True,
    )
    db.add(sa)
    db.commit()
    db.refresh(sa)
    out = _sa_out(sa)
    return ServiceAccountCreated(**out.model_dump(), client_secret=secret)


@router.patch("/service-accounts/{sa_id}", response_model=ServiceAccountOut)
def update_service_account(sa_id: str, payload: ServiceAccountUpdate, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ServiceAccountOut:
    sa = db.get(ServiceAccount, sa_id)
    if sa is None:
        raise HTTPException(status_code=404, detail="service account not found")
    if payload.name is not None:
        sa.name = payload.name
    if payload.scopes is not None:
        sa.scopes = json.dumps(payload.scopes)
    if payload.active is not None:
        sa.active = payload.active
    db.commit()
    db.refresh(sa)
    return _sa_out(sa)


@router.post("/service-accounts/{sa_id}/rotate-secret", response_model=ServiceAccountCreated)
def rotate_service_account_secret(sa_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_iam_admin)) -> ServiceAccountCreated:
    sa = db.get(ServiceAccount, sa_id)
    if sa is None:
        raise HTTPException(status_code=404, detail="service account not found")
    secret = generate_opaque_token(24)
    sa.secret_hash = hash_password(secret)
    db.commit()
    db.refresh(sa)
    out = _sa_out(sa)
    return ServiceAccountCreated(**out.model_dump(), client_secret=secret)
