"""Seed synthetic data: IR tenant, roles, profiles, demo users, service account."""
from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from .config import get_settings
from .models import APTITUDES, IAM_ADMIN_ROLE, Profile, Role, ServiceAccount, Tenant, User
from .security import hash_password

log = logging.getLogger("iam-sandbox.seed")

APTITUDE_LABELS = {
    "expert": "Expert",
    "appointment_handler": "Appointment handler",
    "conversation_manager": "Conversation manager",
    "pilot": "Pilot",
    "perimeter_administrator": "Perimeter administrator",
}

# synthetic seed profiles (aptitude -> profile of same name + admin profile)
SEED_PROFILES = [
    ("expert", "Expert", ["expert"], "Profile carrying the 'expert' aptitude role."),
    ("appointment-handler", "Appointment handler", ["appointment_handler"], "Profile carrying the 'appointment_handler' aptitude role."),
    ("conversation-manager", "Conversation manager", ["conversation_manager"], "Profile carrying the 'conversation_manager' aptitude role."),
    ("pilot", "Pilot", ["pilot"], "Profile carrying the 'pilot' aptitude role."),
    ("perimeter-administrator", "Perimeter administrator", ["perimeter_administrator", IAM_ADMIN_ROLE], "Profile carrying the 'perimeter_administrator' aptitude role."),
    ("iam-admin", "IAM administrator", [IAM_ADMIN_ROLE, "perimeter_administrator"], "Sandbox-internal IAM administration profile."),
    ("backoffice-user", "Backoffice user", [], "Backoffice profile without any aptitude role."),
]


def seed(db: Session) -> None:
    s = get_settings()

    # --- roles
    for name in APTITUDES:
        if not db.query(Role).filter_by(name=name).first():
            db.add(Role(name=name, label=APTITUDE_LABELS[name], description=f"TTT-430 aptitude role '{name}'.", is_aptitude=True))
    if not db.query(Role).filter_by(name=IAM_ADMIN_ROLE).first():
        db.add(Role(name=IAM_ADMIN_ROLE, label="IAM administrator", description="Sandbox-internal role guarding IAM administration endpoints.", is_aptitude=False))
    db.flush()

    # --- dedicated IR tenant
    tenant = db.query(Tenant).filter_by(slug=s.ir_tenant_slug).first()
    if not tenant:
        tenant = Tenant(slug=s.ir_tenant_slug, name=s.ir_tenant_name, kind="ir")
        db.add(tenant)
        db.flush()

    # --- profiles
    roles_by_name = {r.name: r for r in db.query(Role).all()}
    profiles_by_slug = {p.slug: p for p in db.query(Profile).filter_by(tenant_id=tenant.id).all()}
    for slug, name, role_names, desc in SEED_PROFILES:
        profile = profiles_by_slug.get(slug)
        if not profile:
            profile = Profile(tenant_id=tenant.id, slug=slug, name=name, description=desc)
            db.add(profile)
            db.flush()
            profiles_by_slug[slug] = profile
        if not profile.roles:
            profile.roles = [roles_by_name[rn] for rn in role_names if rn in roles_by_name]
    db.flush()

    # --- synthetic users
    def get_or_create_user(email: str, full_name: str, password: str, profile_slug: str) -> None:
        if db.query(User).filter_by(tenant_id=tenant.id, email=email).first():
            return
        db.add(
            User(
                tenant_id=tenant.id,
                email=email,
                full_name=full_name,
                password_hash=hash_password(password),
                kind="backoffice",
                status="active",
                profile_id=profiles_by_slug[profile_slug].id,
            )
        )

    get_or_create_user(s.seed_admin_email, "Sandbox Admin", s.seed_admin_password, "iam-admin")
    get_or_create_user(s.seed_user_email, "Sandbox Expert", s.seed_user_password, "expert")
    get_or_create_user("pilot@ir.example", "Sandbox Pilot", s.seed_user_password, "pilot")
    db.flush()

    # --- service account (secret shown in docs; stored hashed; synthetic)
    if not db.query(ServiceAccount).filter_by(client_id=s.seed_service_client_id).first():
        db.add(
            ServiceAccount(
                tenant_id=tenant.id,
                name="TTT API (simulated Symfony)",
                client_id=s.seed_service_client_id,
                secret_hash=hash_password(s.seed_service_client_secret),
                scopes=json.dumps(["iam:users:read", "users:read-by-aptitude", "iam:admin"]),
                kind="service_account",
                active=True,
            )
        )

    db.commit()
    log.info("seed complete tenant=%s", tenant.slug)
