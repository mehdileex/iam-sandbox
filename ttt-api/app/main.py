"""TTT API Symfony — lightweight simulated adapter + scenario runner + static frontend."""
from __future__ import annotations

import asyncio
import logging
import os
import time
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import ttt
from .scenarios import SCENARIOS, run_scenario

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

IAM_BASE_URL = os.environ.get("IAM_BASE_URL", "http://iam:8000")
TTT_API_CLIENT_ID = os.environ.get("TTT_API_CLIENT_ID", "ttt-api")
TTT_API_CLIENT_SECRET = os.environ.get("TTT_API_CLIENT_SECRET", "synthetic-ttt-api-secret")
IAM_ISSUER = os.environ.get("IAM_ISSUER", "iam-sandbox")
IAM_AUDIENCE = os.environ.get("IAM_AUDIENCE", "ttt")
MAILPIT_API_URL = os.environ.get("MAILPIT_API_URL", "http://mailpit:8025")
SEED_USER_EMAIL = os.environ.get("SEED_USER_EMAIL", "expert@ir.example")
SEED_USER_PASSWORD = os.environ.get("SEED_USER_PASSWORD", "Sandbox-User-123!")
SEED_ADMIN_EMAIL = os.environ.get("SEED_ADMIN_EMAIL", "admin@ir.example")
SEED_ADMIN_PASSWORD = os.environ.get("SEED_ADMIN_PASSWORD", "Sandbox-Admin-123!")

app = FastAPI(
    title="TTT API Symfony (simulated)",
    version="0.1.0",
    description=(
        "Lightweight simulated TTT API adapter. Stands in for the real Symfony TTT API. "
        "Validates JWTs (RS256/JWKS from IAM), checks permissions (TTT-owned), forwards identity calls to IAM. "
        "Serves the dark-mode visual playground at /."
    ),
)

iam = ttt.IAMClient(IAM_BASE_URL, TTT_API_CLIENT_ID, TTT_API_CLIENT_SECRET)

SETTINGS = {
    "iam_base_url": IAM_BASE_URL,
    "iam_issuer": IAM_ISSUER,
    "iam_audience": IAM_AUDIENCE,
    "mailpit_api_url": MAILPIT_API_URL,
    "seed_user_email": SEED_USER_EMAIL,
    "seed_user_password": SEED_USER_PASSWORD,
    "seed_admin_email": SEED_ADMIN_EMAIL,
    "seed_admin_password": SEED_ADMIN_PASSWORD,
    "ttt_api_client_id": TTT_API_CLIENT_ID,
    "ttt_api_client_secret": TTT_API_CLIENT_SECRET,
}


# ---------------- health / config ----------------

@app.get("/ttt-api/health", tags=["meta"])
def health() -> dict:
    return {"status": "ok", "service": "ttt-api-symfony-simulated", "iam_base_url": IAM_BASE_URL}


@app.get("/ttt-api/config", tags=["meta"])
def read_config() -> dict:
    cfg = ttt.get_config()
    cfg["permission_map"] = ttt.PERMISSION_MAP
    return cfg


@app.put("/ttt-api/config", tags=["meta"])
def write_config(patch: dict = Body(...)) -> dict:
    return ttt.update_config({k: patch.get(k) for k in ttt.CONFIG})


@app.get("/ttt-api/permission-map", tags=["meta"])
def permission_map() -> dict:
    return {"permission_map": ttt.PERMISSION_MAP, "note": "endpoint authorization is decided in TTT, not IAM"}


# ---------------- backoffice auth flows (frontend -> TTT -> IAM) ----------------

@app.post("/ttt-api/backoffice/login", tags=["backoffice"])
async def backoffice_login(payload: dict = Body(...)) -> JSONResponse:
    hops: list = []
    hops.append(ttt.hop(0, initiated_by="TTT Admin frontend", to="TTT API Symfony (simulated)",
                        method="POST", url="/ttt-api/backoffice/login",
                        request_body={**payload, "password": "***REDACTED***"},
                        note="frontend starts login; password never echoed", transport="http"))
    body = {
        "email": payload.get("email"),
        "password": payload.get("password"),
        "tenant": payload.get("tenant", "ir"),
    }
    try:
        resp = await iam.request("POST", "/auth/login", json_body=body, hops=hops, note="IAM verifies credentials; issues RS256 JWT + refresh token")
    except ttt.IAMUnavailable as exc:
        out = {"detail": "IAM unavailable", "error": str(exc)}
        return JSONResponse(status_code=503, content={"result": out, "exchanges": hops})
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        data = {}
    status = resp.status_code
    result = data
    if status == 200:
        # attach sanitized hop response for frontend display
        hops.append(ttt.hop(len(hops) + 1, initiated_by="TTT API Symfony (simulated)", to="TTT Admin frontend",
                            method="POST", url="/ttt-api/backoffice/login", response_status=200,
                            response_body=_safe_token_response(data), transport="http",
                            jwt_validated_by="IAM Python", note="TTT forwards IAM tokens to frontend"))
    return JSONResponse(status_code=status, content={"result": result, "exchanges": hops})


def _safe_token_response(data: dict) -> dict:
    out = dict(data)
    if "access_token" in out:
        out["access_token"] = "***JWT-REDACTED*** (decoded claims shown in inspector)"
    if "refresh_token" in out:
        out["refresh_token"] = "***REDACTED***"
    return out


@app.post("/ttt-api/backoffice/refresh", tags=["backoffice"])
async def backoffice_refresh(payload: dict = Body(...)) -> JSONResponse:
    hops: list = []
    try:
        resp = await iam.request("POST", "/auth/refresh", json_body={"refresh_token": payload.get("refresh_token")},
                                 hops=hops, note="refresh token rotation; old token revoked")
    except ttt.IAMUnavailable as exc:
        return JSONResponse(status_code=503, content={"result": {"detail": "IAM unavailable"}, "exchanges": hops})
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        data = {}
    return JSONResponse(status_code=resp.status_code, content={"result": data, "exchanges": hops})


@app.post("/ttt-api/backoffice/logout", tags=["backoffice"])
async def backoffice_logout(payload: dict = Body(...)) -> JSONResponse:
    hops: list = []
    try:
        resp = await iam.request("POST", "/auth/logout", json_body={"refresh_token": payload.get("refresh_token")},
                                 hops=hops, note="revoke refresh token")
    except ttt.IAMUnavailable:
        return JSONResponse(status_code=503, content={"result": {"detail": "IAM unavailable"}, "exchanges": hops})
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        data = {}
    return JSONResponse(status_code=resp.status_code, content={"result": data, "exchanges": hops})


# ---------------- JWT validation + endpoint authorization (simulated Symfony authenticator) ----------------

@app.post("/ttt-api/authorize", tags=["authorization"])
async def authorize(payload: dict = Body(...)) -> JSONResponse:
    """Simulated TTT authenticator + voter.

    1. validate JWT locally (RS256 against IAM JWKS)
    2. confirm user still active in IAM (source of truth)
    3. check TTT permission map (IAM never decides endpoint authorization)
    4. universe check (backoffice vs application)
    """
    token = payload.get("token") or ""
    method = (payload.get("method") or "GET").upper()
    path = payload.get("endpoint") or payload.get("path") or "/"
    universe = ttt.universe_for(path, payload.get("universe"))
    hops: list = []
    steps: list[dict] = []

    hops.append(ttt.hop(0, initiated_by="TTT Admin frontend", to="TTT API Symfony (simulated)",
                        method=method, url=path,
                        request_headers={"authorization": "Bearer ***REDACTED***"}, transport="http"))

    # --- 1. JWT validation (TTT validates, keys from IAM)
    claims = None
    try:
        jwks_doc = await iam.jwks(hops=hops)
        claims = ttt.verify_jwt_with_jwks(token, jwks_doc, SETTINGS["iam_issuer"], SETTINGS["iam_audience"])
        steps.append({"step": "jwt", "ok": True, "by": "TTT API Symfony", "detail": "RS256 signature + iss + aud + exp verified against IAM JWKS"})
        if hops:
            hops[-1]["jwt_validated_by"] = "TTT API Symfony (simulated)"
    except Exception as exc:  # noqa: BLE001
        steps.append({"step": "jwt", "ok": False, "by": "TTT API Symfony", "detail": f"invalid authentication: {exc.__class__.__name__}"})
        return _authz_response(401, "invalid_authentication", steps, hops, "TTT API Symfony")

    kind = claims.get("kind")
    # --- universe check
    if universe == "application" or kind != "backoffice_user":
        steps.append({"step": "universe", "ok": False, "by": "TTT API Symfony",
                      "detail": f"kind={kind} cannot access universe '{universe}'; Backoffice accounts are not business accounts; business accounts live outside IAM"})
        return _authz_response(403, "wrong_universe", steps, hops, "TTT API Symfony", kind=kind, universe=universe)

    # --- 2. live user status in IAM
    try:
        svc = await iam.service_token(hops=hops)
        resp = await iam.request("GET", f"/iam/users/{claims.get('sub')}", token=svc, hops=hops,
                                 note="IAM is source of truth; confirm user active + current roles")
        if resp.status_code != 200:
            steps.append({"step": "iam-user", "ok": False, "by": "IAM Python", "detail": f"IAM returned {resp.status_code}"})
            return _authz_response(401, "user_unknown", steps, hops, "TTT API Symfony")
        user = resp.json()
        if user.get("status") != "active":
            steps.append({"step": "iam-user", "ok": False, "by": "IAM Python", "detail": f"user status={user.get('status')}"})
            return _authz_response(401, "user_disabled", steps, hops, "TTT API Symfony")
        live_roles = user.get("roles", [])
        steps.append({"step": "iam-user", "ok": True, "by": "IAM Python", "detail": f"user active; live roles={live_roles}"})
    except ttt.IAMUnavailable:
        steps.append({"step": "iam-user", "ok": False, "by": "TTT API Symfony", "detail": "IAM unavailable"})
        return _authz_response(503, "iam_unavailable", steps, hops, "TTT API Symfony")

    # --- 3. permission check (TTT)
    # IAM is source of truth: prefer live roles; token claims are a snapshot until expiry
    roles = sorted(live_roles) if live_roles else sorted(claims.get("roles", []) or [])
    match = ttt.match_rule(method, path)
    required = match[1] if match else None
    if required is None:
        steps.append({"step": "permission", "ok": True, "by": "TTT API Symfony", "detail": "no rule; authenticated Backoffice access"})
    elif not required:
        steps.append({"step": "permission", "ok": True, "by": "TTT API Symfony", "detail": "any authenticated Backoffice user"})
    else:
        ok = any(r in roles for r in required)
        steps.append({"step": "permission", "ok": ok, "by": "TTT API Symfony",
                      "detail": f"required any of {required}; principal roles={roles}; matched rule={match[0]}"})
        if not ok:
            return _authz_response(403, "insufficient_permissions", steps, hops, "TTT API Symfony")
    return _authz_response(200, "allowed", steps, hops, None, claims=claims, roles=roles, universe=universe, rule=match[0] if match else None, required=required)


def _authz_response(status: int, code: str, steps: list, hops: list, error_handled_by: str | None, **extra) -> JSONResponse:
    out_hops = list(hops)
    out_hops.append(ttt.hop(len(out_hops) + 1, initiated_by="TTT API Symfony (simulated)", to="TTT Admin frontend",
                            method="POST", url="/ttt-api/authorize", response_status=status,
                            response_body={"code": code}, transport="http",
                            error_handled_by=error_handled_by, permission_checked_by="TTT API Symfony (simulated)"))
    body = {"allowed": status == 200, "code": code, "status": status, "steps": steps, "exchanges": out_hops, **extra}
    return JSONResponse(status_code=200, content=body)  # HTTP 200 wrapper; inner 'status' = simulated app status


# ---------------- simulated TTT protected resources ----------------

@app.get("/ttt-api/ttt/appointments", tags=["ttt-resources"])
async def ter_appointments() -> dict:
    return {"appointments": [{"id": "appt-1001", "label": "synthetic appointment"}], "note": "requires appointment_handler/pilot via TTT-api /ttt-api/authorize"}


# ---------------- admin passthrough (frontend -> TTT -> IAM) with TTT guards ----------------

async def _forward(request: Request, method: str, iam_path: str, json_body=None, params=None) -> JSONResponse:
    hops: list = []
    auth = request.headers.get("authorization")
    token = auth.removeprefix("Bearer ").strip() if auth else None
    hops.append(ttt.hop(0, initiated_by="TTT Admin frontend", to="TTT API Symfony (simulated)",
                        method=method, url=f"/ttt-api/admin{iam_path}",
                        request_headers={"authorization": "Bearer ***REDACTED***" if token else {}},
                        request_body=json_body, transport="http", note="forwarded to IAM"))
    try:
        resp = await iam.request(method, iam_path, token=token, json_body=json_body, params=params,
                                 hops=hops, note="IAM admin operation; IAM is source of truth")
    except ttt.IAMUnavailable as exc:
        return JSONResponse(status_code=503, content={"detail": "IAM unavailable", "exchanges": hops})
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        data = resp.text
    return JSONResponse(status_code=resp.status_code, content={"result": data, "exchanges": hops})


@app.api_route("/ttt-api/admin/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], tags=["admin-passthrough"])
async def admin_passthrough(path: str, request: Request) -> JSONResponse:
    body = None
    if request.method in ("POST", "PUT", "PATCH"):
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            body = None
    method = request.method
    iam_path = "/iam/" + path
    # TTT-level guard: aptitude removal referenced by TTT business assignments
    if method == "PUT" and path.endswith("/roles") and path.startswith("profiles/") and body is not None and isinstance(body, dict) and "roles" in body:
        blocked = await _check_aptitude_removal(request, iam_path, body["roles"])
        if blocked is not None:
            return blocked
    return await _forward(request, method, iam_path, json_body=body, params=dict(request.query_params))


async def _check_aptitude_removal(request: Request, iam_path: str, new_roles: list[str]) -> JSONResponse | None:
    """TTT-430: aptitude removal must not break business assignments. Checked in TTT, not IAM."""
    auth = request.headers.get("authorization")
    token = auth.removeprefix("Bearer ").strip() if auth else None
    try:
        current = await iam.request("GET", iam_path.rsplit("/roles", 1)[0], token=token, hops=None)
        current_roles = current.json().get("roles", []) if current.status_code == 200 else []
    except Exception:  # noqa: BLE001
        current_roles = []
    removed = [r for r in current_roles if r not in new_roles]
    # only guard removal of *aptitude* roles
    removed_aptitudes = [r for r in removed if r in _APTITUDES]
    blocked_refs = []
    for apt in removed_aptitudes:
        refs = ttt.assignments_referencing(apt)
        if refs:
            blocked_refs.append({"aptitude": apt, "assignments": refs})
    if blocked_refs:
        return JSONResponse(status_code=409, content={
            "detail": "aptitude still referenced by TTT business assignments",
            "blocked": blocked_refs,
            "note": "IAM does not know about business assignments; TTT blocks this change (TTT-430).",
        })
    return None


_APTITUDES = {"expert", "appointment_handler", "conversation_manager", "pilot", "perimeter_administrator"}


@app.get("/ttt-api/ttt/business-assignments", tags=["ttt-resources"])
def list_business_assignments() -> dict:
    return {"assignments": ttt.BUSINESS_ASSIGNMENTS, "note": "business assignments live in TTT, not IAM"}


# ---------------- scenarios ----------------

@app.get("/ttt-api/scenarios", tags=["scenarios"])
def list_scenarios() -> dict:
    return {"scenarios": SCENARIOS}


@app.post("/ttt-api/scenarios/{name}", tags=["scenarios"])
async def trigger_scenario(name: str, payload: dict | None = Body(default=None)) -> JSONResponse:
    start = time.perf_counter()
    try:
        result = await run_scenario(name, iam=iam, settings=SETTINGS, params=payload or {})
    except KeyError:
        raise HTTPException(status_code=404, detail=f"unknown scenario '{name}'") from None
    except ttt.IAMUnavailable as exc:
        result = {"ok": False, "error": f"IAM unavailable: {exc}", "exchanges": []}
    duration = (time.perf_counter() - start) * 1000
    if isinstance(result, dict):
        result.setdefault("name", name)
        result["total_duration_ms"] = round(duration, 2)
    return JSONResponse(status_code=200, content=result)


# ---------------- static frontend ----------------

STATIC_DIR = Path(__file__).parent / "static"
app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="frontend")


# reset service token when config changes handled implicitly; nothing else
