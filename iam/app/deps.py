"""FastAPI dependencies: current principal, admin guards."""
from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .db import get_db
from .models import IAM_ADMIN_ROLE, ServiceAccount, User
from .security import decode_access_token

bearer = HTTPBearer(auto_error=False)


class Principal:
    def __init__(self, claims: dict):
        self.claims = claims

    @property
    def sub(self) -> str:
        return self.claims.get("sub", "")

    @property
    def tenant_id(self) -> str:
        return self.claims.get("tid", "")

    @property
    def kind(self) -> str:
        return self.claims.get("kind", "")

    @property
    def roles(self) -> list[str]:
        return list(self.claims.get("roles", []) or [])

    @property
    def scopes(self) -> list[str]:
        return self.claims.get("scope", "").split() if self.claims.get("scope") else []

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "iam:admin" in self.scopes


def _unauthorized(detail: str = "invalid or expired authentication") -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def current_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    if credentials is None or not credentials.credentials:
        raise _unauthorized("missing bearer token")
    token = credentials.credentials
    try:
        claims = decode_access_token(token, verify=True)
    except Exception as exc:  # noqa: BLE001
        raise _unauthorized(f"invalid authentication: {exc.__class__.__name__}") from exc
    return Principal(claims)


def current_user(
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> User:
    """Resolve principal to a live IAM user; disabled/pending users are rejected."""
    if principal.kind != "backoffice_user":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="backoffice user required")
    user = db.get(User, principal.sub)
    if user is None:
        raise _unauthorized("unknown user")
    if user.status == "disabled":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="user_disabled")
    if user.status != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="account_not_activated")
    return user


def require_iam_admin(
    principal: Principal = Depends(current_principal),
    db: Session = Depends(get_db),
) -> Principal:
    """IAM administration: human with iam_admin/perimeter_administrator, or service account with iam:admin."""
    if principal.kind == "service_account":
        if principal.has_scope("iam:admin"):
            return principal
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="missing scope iam:admin")
    # re-check live user status
    user = db.get(User, principal.sub)
    if user is None or user.status != "active":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="user not active")
    if IAM_ADMIN_ROLE in user.roles or "perimeter_administrator" in user.roles:
        return principal
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient permissions")


def require_scope(scope: str):
    def _dep(principal: Principal = Depends(current_principal), db: Session = Depends(get_db)) -> Principal:
        if principal.kind == "service_account":
            if principal.has_scope(scope) or principal.has_scope("iam:admin"):
                return principal
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"missing scope {scope}")
        user = db.get(User, principal.sub)
        if user is None or user.status != "active":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="user not active")
        if IAM_ADMIN_ROLE in user.roles or scope in user.roles or "perimeter_administrator" in user.roles:
            return principal
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"missing scope {scope}")

    return _dep
