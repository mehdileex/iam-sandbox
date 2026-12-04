"""Pydantic schemas for the simulated IAM API."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

# ---------- auth ----------

class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    tenant: str | None = None  # tenant slug; defaults to IR tenant


class UserBrief(BaseModel):
    id: str
    email: str
    full_name: str
    tenant_id: str
    kind: str
    status: str
    profile_id: str
    profile_slug: str
    profile_name: str
    roles: list[str]
    created_at: datetime | None = None
    last_login_at: datetime | None = None

    @field_validator("email")
    @classmethod
    def lower_email(cls, v: str) -> str:
        return v.lower()


class TokenResponse(BaseModel):
    token_type: str = "Bearer"
    access_token: str
    refresh_token: str
    expires_in: int
    user: UserBrief


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr
    tenant: str | None = None


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=8)


class ActivateRequest(BaseModel):
    token: str
    password: str | None = Field(default=None, min_length=8)
    full_name: str | None = None


class ServiceAccountTokenRequest(BaseModel):
    client_id: str
    client_secret: str


class ServiceAccountTokenResponse(BaseModel):
    token_type: str = "Bearer"
    access_token: str
    expires_in: int
    scope: str = ""


class RuntimeConfigPatch(BaseModel):
    access_token_ttl_seconds: int | None = Field(default=None, ge=1, le=86400)
    refresh_token_ttl_seconds: int | None = Field(default=None, ge=1)


# ---------- admin ----------

class TenantCreate(BaseModel):
    slug: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1, max_length=128)
    kind: str = "customer"


class TenantUpdate(BaseModel):
    name: str | None = None
    kind: str | None = None


class TenantOut(BaseModel):
    id: str
    slug: str
    name: str
    kind: str
    created_at: datetime | None = None


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    label: str = Field(min_length=1, max_length=128)
    description: str = ""
    is_aptitude: bool = False


class RoleUpdate(BaseModel):
    label: str | None = None
    description: str | None = None
    is_aptitude: bool | None = None


class RoleOut(BaseModel):
    id: str
    name: str
    label: str
    description: str
    is_aptitude: bool


class ProfileCreate(BaseModel):
    slug: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str = Field(min_length=1, max_length=128)
    description: str = ""
    tenant: str | None = None  # tenant slug
    roles: list[str] = []  # role names


class ProfileUpdate(BaseModel):
    name: str | None = None
    description: str | None = None


class ProfileRolesUpdate(BaseModel):
    roles: list[str]  # role names; replaces full set


class ProfileOut(BaseModel):
    id: str
    tenant_id: str
    slug: str
    name: str
    description: str
    roles: list[str]
    user_count: int = 0
    created_at: datetime | None = None
    updated_at: datetime | None = None


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = ""
    tenant: str | None = None
    profile: str  # profile id OR slug; exactly one profile is required
    password: str | None = Field(default=None, min_length=8)
    status: str = "pending_activation"  # 'pending_activation' | 'active'
    send_activation_email: bool = True

    @field_validator("email")
    @classmethod
    def lower_email(cls, v: str) -> str:
        return v.lower()


class UserUpdate(BaseModel):
    full_name: str | None = None
    email: EmailStr | None = None
    password: str | None = Field(default=None, min_length=8)


class ProfileAssign(BaseModel):
    profile: str  # profile id OR slug


class ServiceAccountCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    tenant: str | None = None
    scopes: list[str] = []
    client_id: str | None = None


class ServiceAccountUpdate(BaseModel):
    name: str | None = None
    scopes: list[str] | None = None
    active: bool | None = None


class ServiceAccountOut(BaseModel):
    id: str
    tenant_id: str
    name: str
    client_id: str
    kind: str
    scopes: list[str]
    active: bool
    created_at: datetime | None = None
    last_used_at: datetime | None = None


class ServiceAccountCreated(ServiceAccountOut):
    client_secret: str  # returned ONCE at creation / rotation; never stored in clear
