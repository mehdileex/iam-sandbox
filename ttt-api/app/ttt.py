"""Lightweight simulated TTT API adapter (stands in for the real Symfony TTT API).

Actor model:  TTT Admin frontend  ->  TTT API Symfony (simulated here)  ->  IAM Python

What the real TTT API keeps (NOT IAM): business assignments + endpoint authorization.
What IAM keeps: identities + roles (source of truth for Backoffice).

Every HTTP exchange is recorded (sanitized) so the UI can display the full sequence.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from typing import Any

import httpx
import jwt

log = logging.getLogger("ttt-api")

REDACT_KEYS = {
    "password", "new_password", "client_secret", "secret", "secret_hash",
    "password_hash", "token", "access_token", "refresh_token", "authorization",
    "api_key", "x-api-key", "private_key", "activation_token",
}
import re

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def sanitize(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if k.lower() in REDACT_KEYS else sanitize(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [sanitize(v) for v in obj]
    if isinstance(obj, str):
        return _JWT_RE.sub("***JWT-REDACTED***", obj)
    return obj


# ---------------- runtime config ----------------

CONFIG: dict[str, Any] = {
    "latency_ms": 0,             # artificial latency per simulated hop
    "iam_available": True,       # simulated IAM availability
    "iam_failure_mode": "none",  # 'none' | 'error_500' | 'timeout'
    "simulated_timeout_ms": 3000,
}


def get_config() -> dict:
    return dict(CONFIG)


def update_config(patch: dict) -> dict:
    for k, v in patch.items():
        if v is not None and k in CONFIG:
            CONFIG[k] = v
    return get_config()


# ---------------- exchange recording ----------------

def hop(
    seq: int,
    *,
    initiated_by: str,
    to: str,
    method: str,
    url: str,
    request_headers: dict | None = None,
    request_body: Any = None,
    response_status: int | None = None,
    response_body: Any = None,
    duration_ms: float = 0.0,
    note: str = "",
    transport: str = "http",
    jwt_validated_by: str | None = None,
    permission_checked_by: str | None = None,
    error_handled_by: str | None = None,
) -> dict:
    return {
        "seq": seq,
        "initiated_by": initiated_by,
        "to": to,
        "transport": transport,
        "request": {
            "method": method,
            "url": url,
            "headers": sanitize(request_headers or {}),
            "body": sanitize(request_body),
        },
        "response": {
            "status": response_status,
            "body": sanitize(response_body),
        },
        "duration_ms": round(duration_ms, 2),
        "note": note,
        "jwt_validated_by": jwt_validated_by,
        "permission_checked_by": permission_checked_by,
        "error_handled_by": error_handled_by,
    }


class IAMUnavailable(Exception):
    pass


# ---------------- IAM client ----------------

class IAMClient:
    def __init__(self, base_url: str, service_client_id: str, service_client_secret: str):
        self.base_url = base_url.rstrip("/")
        self.service_client_id = service_client_id
        self.service_client_secret = service_client_secret
        self._service_token: str | None = None
        self._service_token_exp: float = 0.0
        self._jwks_cache: dict | None = None

    async def _sleep_latency(self) -> None:
        ms = int(CONFIG.get("latency_ms") or 0)
        if ms > 0:
            await asyncio.sleep(ms / 1000.0)

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: Any = None,
        params: dict | None = None,
        hops: list | None = None,
        note: str = "",
        initiated_by: str = "TTT API Symfony (simulated)",
    ) -> httpx.Response:
        await self._sleep_latency()
        url = f"{self.base_url}{path}"
        headers = {"accept": "application/json"}
        if token:
            headers["authorization"] = f"Bearer {token}"
        if json_body is not None:
            headers["content-type"] = "application/json"

        # --- simulated IAM failure injection
        if not CONFIG.get("iam_available", True):
            exc = IAMUnavailable("simulated IAM outage")
            if hops is not None:
                hops.append(hop(len(hops) + 1, initiated_by=initiated_by, to="IAM Python",
                                method=method, url=url, request_headers=headers, request_body=json_body,
                                response_status=None, response_body={"error": "IAM unavailable (simulated)"},
                                duration_ms=0.0, note=note or "IAM call short-circuited",
                                error_handled_by="TTT API Symfony (simulated)"))
            raise exc
        if CONFIG.get("iam_failure_mode") == "error_500":
            if hops is not None:
                hops.append(hop(len(hops) + 1, initiated_by=initiated_by, to="IAM Python",
                                method=method, url=url, request_headers=headers, request_body=json_body,
                                response_status=500, response_body={"detail": "simulated IAM failure"},
                                duration_ms=0.0, note=note, error_handled_by="TTT API Symfony (simulated)"))
            raise IAMUnavailable("simulated IAM 500")

        start = time.perf_counter()
        try:
            timeout_s = (int(CONFIG.get("simulated_timeout_ms") or 3000)) / 1000.0
            async with httpx.AsyncClient(timeout=timeout_s) as client:
                resp = await client.request(method, url, headers=headers, json=json_body, params=params)
        except httpx.HTTPError as exc:
            dur = (time.perf_counter() - start) * 1000
            if hops is not None:
                hops.append(hop(len(hops) + 1, initiated_by=initiated_by, to="IAM Python",
                                method=method, url=url, request_headers=headers, request_body=json_body,
                                response_status=None, response_body={"error": str(exc)},
                                duration_ms=dur, note=note, error_handled_by="TTT API Symfony (simulated)"))
            raise IAMUnavailable(str(exc)) from exc
        dur = (time.perf_counter() - start) * 1000
        try:
            body: Any = resp.json()
        except Exception:  # noqa: BLE001
            body = resp.text
        if hops is not None:
            hops.append(hop(len(hops) + 1, initiated_by=initiated_by, to="IAM Python",
                            method=method, url=url, request_headers=headers, request_body=json_body,
                            response_status=resp.status_code, response_body=body,
                            duration_ms=dur, note=note))
        return resp

    async def service_token(self, hops: list | None = None) -> str:
        now = time.time()
        if self._service_token and now < self._service_token_exp - 30:
            return self._service_token
        resp = await self.request(
            "POST", "/auth/service-accounts/token",
            json_body={"client_id": self.service_client_id, "client_secret": self.service_client_secret},
            hops=hops, note="TTT API authenticates as service account 'ttt-api'",
        )
        resp.raise_for_status()
        data = resp.json()
        self._service_token = data["access_token"]
        self._service_token_exp = now + float(data.get("expires_in", 900))
        return self._service_token

    async def jwks(self, hops: list | None = None, force: bool = False) -> dict:
        if self._jwks_cache and not force:
            return self._jwks_cache
        resp = await self.request("GET", "/.well-known/jwks.json", hops=hops, note="fetch IAM public keys (JWKS)")
        resp.raise_for_status()
        self._jwks_cache = resp.json()
        return self._jwks_cache


# ---------------- JWT validation (TTT side) ----------------

def verify_jwt_with_jwks(token: str, jwks_doc: dict, issuer: str, audience: str) -> dict:
    header = jwt.get_unverified_header(token)
    kid = header.get("kid")
    key = None
    for k in jwks_doc.get("keys", []):
        if k.get("kid") == kid or kid is None:
            key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(k))
            break
    if key is None:
        raise jwt.InvalidTokenError("no matching JWKS key")
    return jwt.decode(token, key=key, algorithms=["RS256"], issuer=issuer, audience=audience)


# ---------------- TTT permission map (simulated Symfony security) ----------------

# required roles per endpoint; EMPTY list = any authenticated Backoffice user.
# IAM never sees these decisions. Keys match "METHOD /path"; '*' suffix = prefix match.
PERMISSION_MAP: dict[str, list[str]] = {
    "GET /ttt/api/backoffice/me": [],
    "GET /ttt/api/backoffice/dashboard": [],
    "GET /ttt/api/appointments": ["appointment_handler", "pilot", "perimeter_administrator"],
    "POST /ttt/api/appointments": ["appointment_handler", "pilot"],
    "GET /ttt/api/conversations": ["conversation_manager", "pilot", "perimeter_administrator"],
    "GET /ttt/api/expertises": ["expert", "pilot", "perimeter_administrator"],
    "GET /ttt/api/users": ["perimeter_administrator", "iam_admin"],
    "PUT /ttt/api/profiles/{id}/roles": ["perimeter_administrator", "iam_admin"],
    "GET /ttt/api/pilot/overview": ["pilot"],
    "GET /ttt/api/perimeter": ["perimeter_administrator"],
    # application universe (business app) - Backoffice tokens are not valid here
    "GET /app/api/me": [],
    "GET /app/api/offers": ["expert"],
}

# universe per path prefix; Backoffice-only tokens are rejected in 'application'
UNIVERSE_PREFIXES = [("/app/", "application")]


def universe_for(path: str, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    for prefix, u in UNIVERSE_PREFIXES:
        if path.startswith(prefix):
            return u
    return "backoffice"


def match_rule(method: str, path: str) -> tuple[str, list[str]] | None:
    key = f"{method.upper()} {path}"
    if key in PERMISSION_MAP:
        return key, PERMISSION_MAP[key]
    # normalize {id} segments + prefix match
    for pattern, roles in PERMISSION_MAP.items():
        pm, pp = pattern.split(" ", 1)
        if pm != method.upper():
            continue
        if pp.endswith("*") and path.startswith(pp[:-1]):
            return pattern, roles
        # template matching: segments with {x}
        psegs = pp.strip("/").split("/")
        asegs = path.strip("/").split("/")
        if len(psegs) == len(asegs) and all(p == a or (p.startswith("{") and p.endswith("}")) for p, a in zip(psegs, asegs)):
            return pattern, roles
    return None


# ---------------- TTT business assignments (NOT in IAM) ----------------

# Simulated TTT-side store. Business assignments reference aptitudes; IAM knows nothing about them.
BUSINESS_ASSIGNMENTS: list[dict] = [
    {"id": "assign-001", "appointment_id": "appt-1001", "user": "expert@ir.example", "aptitude": "expert", "reference": "TTT business assignment"},
    {"id": "assign-002", "appointment_id": "appt-1002", "user": "expert@ir.example", "aptitude": "expert", "reference": "TTT business assignment"},
    {"id": "assign-003", "appointment_id": "appt-1003", "user": "pilot@ir.example", "aptitude": "pilot", "reference": "TTT business assignment"},
]


def assignments_referencing(aptitude: str) -> list[dict]:
    return [a for a in BUSINESS_ASSIGNMENTS if a.get("aptitude") == aptitude]


# ---------------- scenario helpers ----------------

def synthetic_email(kind: str) -> str:
    return f"scenario-{kind}-{uuid.uuid4().hex[:8]}@ir.example"
