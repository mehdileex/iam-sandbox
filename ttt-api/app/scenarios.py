"""One-click reproducible interactive scenarios (TTT-430 sandbox).

Every scenario executes REAL HTTP calls to IAM and returns the full sanitized
exchange list so the UI can render the sequence:
  TTT Admin frontend -> TTT API Symfony (simulated) -> IAM Python
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from . import ttt

SCENARIOS = [
    {"name": "successful-backoffice-login", "title": "Successful Backoffice login", "description": "Valid credentials -> RS256 access token + refresh token; roles from IAM profile."},
    {"name": "invalid-credentials", "title": "Invalid credentials", "description": "Wrong password -> 401; no token issued."},
    {"name": "expired-access-token-refresh", "title": "Expired access token followed by refresh", "description": "Short TTL -> 401 on expired access token -> refresh rotation -> 200."},
    {"name": "invalid-revoked-refresh-token", "title": "Invalid or revoked refresh token", "description": "Unknown token -> 401; logged-out token -> 401 (revocation)."},
    {"name": "insufficient-permissions-403", "title": "Insufficient permissions (403)", "description": "Authenticated user lacks TTT-required role -> 403 decided by TTT."},
    {"name": "invalid-authentication-401", "title": "Invalid authentication (401)", "description": "Missing/garbage token -> 401; TTT rejects before any business logic."},
    {"name": "disabled-iam-user", "title": "Disabled IAM user", "description": "User disabled in IAM -> existing token rejected + refresh rejected."},
    {"name": "profile-modification-role-propagation", "title": "Profile modification and role propagation", "description": "Admin edits profile roles in IAM; new tokens carry new roles; TTT authorization changes."},
    {"name": "password-reset", "title": "Password reset", "description": "forgot-password -> Mailpit email -> reset-password -> login with new password; sessions revoked."},
    {"name": "first-connection", "title": "First connection", "description": "Admin creates pending_activation user -> activation email (Mailpit) -> activate + set password -> login."},
    {"name": "iam-unavailable", "title": "IAM unavailable", "description": "Simulated IAM outage -> TTT returns 503; no token issued."},
    {"name": "backoffice-universe-violation", "title": "Backoffice account attempting to access the application universe", "description": "Backoffice JWT presented to application-universe endpoint -> 403; business accounts live outside IAM."},
    {"name": "service-account-users-by-aptitude", "title": "Service account retrieving users by aptitude", "description": "Authorized service account queries users by aptitude; unauthorized one gets 403."},
    {"name": "aptitude-removal-referenced-by-ttt", "title": "Attempted removal of an aptitude still referenced by TTT business assignments", "description": "TTT blocks aptitude removal (409) when business assignments reference it; IAM never sees it."},
]


async def run_scenario(name: str, *, iam: ttt.IAMClient, settings: dict, params: dict) -> dict:
    handler = _HANDLERS.get(name)
    if handler is None:
        raise KeyError(name)
    hops: list[dict] = []
    ctx = _Ctx(iam=iam, settings=settings, params=params, hops=hops)
    result = await handler(ctx)
    return {"ok": result.pop("ok", True), "name": name, "result": result, "exchanges": hops}


class _Ctx:
    def __init__(self, *, iam: ttt.IAMClient, settings: dict, params: dict, hops: list):
        self.iam = iam
        self.s = settings
        self.params = params
        self.hops = hops

    def synthetic_frontend_hop(self, title: str, url: str, note: str) -> None:
        self.hops.append(ttt.hop(len(self.hops) + 1, initiated_by="TTT Admin frontend", to="TTT API Symfony (simulated)",
                                 method="POST", url=url, note=note, transport="http"))

    async def service_token(self) -> str:
        return await self.iam.service_token(hops=self.hops)

    async def login_seed_user(self, email: str | None = None, password: str | None = None) -> dict:
        resp = await self.iam.request("POST", "/auth/login", json_body={
            "email": email or self.s["seed_user_email"],
            "password": password or self.s["seed_user_password"],
            "tenant": "ir",
        }, hops=self.hops, note="login")
        resp.raise_for_status()
        return resp.json()

    async def authorize(self, token: str, method: str, endpoint: str, universe: str | None = None) -> dict:
        """Reuse tER-api's own authorize logic without extra HTTP; recorded as simulated hops."""
        hops_before = len(self.hops)
        # call IAM for live user like authorize() does
        jwks_doc = await self.iam.jwks(hops=self.hops)
        claims = ttt.verify_jwt_with_jwks(token, jwks_doc, self.s["iam_issuer"], self.s["iam_audience"])
        svc = await self.service_token()
        resp = await self.iam.request("GET", f"/iam/users/{claims.get('sub')}", token=svc, hops=self.hops, note="live user check")
        user = resp.json() if resp.status_code == 200 else {}
        live = user.get("roles", []) or []
        roles = sorted(live) if live else sorted(claims.get("roles", []) or [])
        match = ttt.match_rule(method, endpoint)
        required = match[1] if match else None
        ok = user.get("status") == "active" and (not required or any(r in roles for r in required))
        uv = ttt.universe_for(endpoint, universe)
        if uv == "application" or claims.get("kind") != "backoffice_user":
            ok = False
        return {"allowed": ok, "roles": roles, "required": required, "universe": uv, "claims": claims, "user_status": user.get("status")}


# ---------------- scenario implementations ----------------

async def _successful_login(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Successful Backoffice login", "/ttt-api/backoffice/login", "one-click scenario")
    tokens = await ctx.login_seed_user()
    claims = ttt.verify_jwt_with_jwks(tokens["access_token"], await ctx.iam.jwks(hops=ctx.hops), ctx.s["iam_issuer"], ctx.s["iam_audience"])
    return {"ok": True, "roles": claims.get("roles"), "profile": claims.get("profile"), "expires_in": tokens["expires_in"], "kind": claims.get("kind")}


async def _invalid_credentials(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Invalid credentials", "/ttt-api/backoffice/login", "one-click scenario")
    resp = await ctx.iam.request("POST", "/auth/login", json_body={"email": ctx.s["seed_user_email"], "password": "definitely-wrong", "tenant": "ir"}, hops=ctx.hops)
    return {"ok": False, "status": resp.status_code, "body": _json(resp), "note": "no token issued; 401"}


async def _expired_access_token_refresh(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Expired access token + refresh", "/ttt-api/backoffice/login", "one-click scenario")
    svc = await ctx.service_token()
    # shrink TTL to 1s for this scenario
    cfg = await ctx.iam.request("GET", "/auth/config", token=svc, hops=ctx.hops, note="read runtime config")
    prev_ttl = (cfg.json() or {}).get("access_token_ttl_seconds", 900) if cfg.status_code == 200 else 900
    await ctx.iam.request("PUT", "/auth/config", token=svc, json_body={"access_token_ttl_seconds": 1}, hops=ctx.hops, note="set access TTL=1s for scenario")
    try:
        tokens = await ctx.login_seed_user()
        access = tokens["access_token"]
        refresh_token = tokens["refresh_token"]
        await asyncio.sleep(1.3)
        # expired access token
        try:
            claims = ttt.verify_jwt_with_jwks(access, await ctx.iam.jwks(hops=ctx.hops), ctx.s["iam_issuer"], ctx.s["iam_audience"])
            expired_ok = True
            err = None
        except Exception as exc:  # noqa: BLE001
            expired_ok = False
            err = exc.__class__.__name__
        ctx.hops.append(ttt.hop(len(ctx.hops) + 1, initiated_by="TTT API Symfony (simulated)", to="IAM Python", method="VERIFY", url="local JWKS verify", response_status=401 if not expired_ok else 200, response_body={"detail": err or "ok"}, note="expired access token rejected locally by TTT", jwt_validated_by="TTT API Symfony (simulated)", error_handled_by="TTT API Symfony (simulated)", transport="local"))
        # also show IAM-side rejection of expired token
        me = await ctx.iam.request("GET", "/auth/me", token=access, hops=ctx.hops, note="expired access token -> 401")
        refresh_resp = await ctx.iam.request("POST", "/auth/refresh", json_body={"refresh_token": refresh_token}, hops=ctx.hops, note="refresh rotation")
        ok = refresh_resp.status_code == 200
        new_access = refresh_resp.json().get("access_token") if ok else None
        me_after = await ctx.iam.request("GET", "/auth/me", token=new_access, hops=ctx.hops, note="new access token works") if new_access else None
        return {"ok": ok, "expired_rejected": not expired_ok, "iam_me_status_with_expired": me.status_code, "refresh_status": refresh_resp.status_code, "me_after_refresh": me_after.status_code if me_after else None, "note": "refresh token rotated; old refresh token now revoked"}
    finally:
        await ctx.iam.request("PUT", "/auth/config", token=svc, json_body={"access_token_ttl_seconds": prev_ttl}, hops=ctx.hops, note="restore TTL")


async def _invalid_revoked_refresh(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Invalid or revoked refresh token", "/ttt-api/backoffice/login", "one-click scenario")
    tokens = await ctx.login_seed_user()
    refresh_token = tokens["refresh_token"]
    bad = await ctx.iam.request("POST", "/auth/refresh", json_body={"refresh_token": "not-a-real-token"}, hops=ctx.hops, note="unknown token")
    logout = await ctx.iam.request("POST", "/auth/logout", json_body={"refresh_token": refresh_token}, hops=ctx.hops, note="revoke via logout")
    reuse = await ctx.iam.request("POST", "/auth/refresh", json_body={"refresh_token": refresh_token}, hops=ctx.hops, note="reuse revoked token")
    return {"ok": bad.status_code == 401 and reuse.status_code == 401, "unknown_token_status": bad.status_code, "logout_revoked": logout.json(), "revoked_reuse_status": reuse.status_code}


async def _insufficient_permissions(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Insufficient permissions (403)", "/ttt-api/authorize", "one-click scenario")
    tokens = await ctx.login_seed_user()  # expert@ir.example - no admin aptitude
    authz = await ctx.authorize(tokens["access_token"], "GET", "/ttt/api/users")
    return {"ok": not authz["allowed"], "allowed": authz["allowed"], "roles": authz["roles"], "required": authz["required"], "note": "TTT checks permissions; IAM only supplies roles"}


async def _invalid_authentication(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Invalid authentication (401)", "/ttt-api/authorize", "one-click scenario")
    hops_before = len(ctx.hops)
    jwks_doc = await ctx.iam.jwks(hops=ctx.hops)
    results = {}
    try:
        ttt.verify_jwt_with_jwks("garbage.token.here", jwks_doc, ctx.s["iam_issuer"], ctx.s["iam_audience"])
        results["garbage_token"] = "accepted?!"
    except Exception as exc:  # noqa: BLE001
        results["garbage_token"] = f"rejected: {exc.__class__.__name__}"
    me = await ctx.iam.request("GET", "/auth/me", token="garbage.token.here", hops=ctx.hops, note="IAM also rejects invalid token")
    results["iam_me_status"] = me.status_code
    ctx.hops.append(ttt.hop(len(ctx.hops) + 1, initiated_by="TTT API Symfony (simulated)", to="TTT Admin frontend", method="POST", url="/ttt-api/authorize", response_status=401, response_body={"code": "invalid_authentication"}, transport="http", error_handled_by="TTT API Symfony (simulated)"))
    return {"ok": me.status_code == 401, **results}


async def _disabled_user(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Disabled IAM user", "/ttt-api/backoffice/login", "one-click scenario")
    svc = await ctx.service_token()
    email = ttt.synthetic_email("disabled")
    created = await ctx.iam.request("POST", "/iam/users", token=svc, json_body={
        "email": email, "full_name": "Scenario Disabled", "profile": "expert",
        "password": "Sandbox-Scenario-123!", "status": "active", "send_activation_email": False,
    }, hops=ctx.hops, note="create synthetic user")
    created.raise_for_status()
    uid = created.json()["id"]
    tokens = await ctx.login_seed_user(email, "Sandbox-Scenario-123!")
    me_ok = await ctx.iam.request("GET", "/auth/me", token=tokens["access_token"], hops=ctx.hops, note="active user")
    await ctx.iam.request("POST", f"/iam/users/{uid}/deactivate", token=svc, hops=ctx.hops, note="admin disables user in IAM")
    me_after = await ctx.iam.request("GET", "/auth/me", token=tokens["access_token"], hops=ctx.hops, note="existing access token rejected")
    refresh_after = await ctx.iam.request("POST", "/auth/refresh", json_body={"refresh_token": tokens["refresh_token"]}, hops=ctx.hops, note="refresh rejected for disabled user")
    authz = None
    try:
        authz = await ctx.authorize(tokens["access_token"], "GET", "/ttt/api/backoffice/dashboard")
    except Exception as exc:  # noqa: BLE001
        authz = {"error": exc.__class__.__name__}
    return {"ok": me_after.status_code in (401, 403) and refresh_after.status_code in (401, 403),
            "me_before_disable": me_ok.status_code, "me_after_disable": me_after.status_code,
            "refresh_after_disable": refresh_after.status_code, "ter_authorize": {"allowed": authz.get("allowed"), "user_status": authz.get("user_status")},
            "note": "JWT still cryptographically valid until exp, but IAM live-status check + refresh reject disabled user"}


async def _profile_modification(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Profile modification and role propagation", "/ttt-api/admin/profiles", "one-click scenario")
    svc = await ctx.service_token()
    email = ttt.synthetic_email("propagation")
    # temp profile + user
    prof = await ctx.iam.request("POST", "/iam/profiles", token=svc, json_body={"slug": f"scenario-{email.split('@')[0][-8:]}", "name": "Scenario profile", "roles": ["expert"], "tenant": "ir"}, hops=ctx.hops)
    prof.raise_for_status()
    profile_id = prof.json()["id"]
    created = await ctx.iam.request("POST", "/iam/users", token=svc, json_body={"email": email, "full_name": "Scenario Prop", "profile": profile_id, "password": "Sandbox-Scenario-123!", "status": "active", "send_activation_email": False}, hops=ctx.hops)
    created.raise_for_status()
    before = await ctx.login_seed_user(email, "Sandbox-Scenario-123!")
    claims_before = ttt.verify_jwt_with_jwks(before["access_token"], await ctx.iam.jwks(hops=ctx.hops), ctx.s["iam_issuer"], ctx.s["iam_audience"])
    # TTT check before change
    authz_before = await ctx.authorize(before["access_token"], "GET", "/ttt/api/pilot/overview")
    # admin modifies profile roles in IAM
    await ctx.iam.request("PUT", f"/iam/profiles/{profile_id}/roles", token=svc, json_body={"roles": ["expert", "pilot"]}, hops=ctx.hops, note="IAM admin adds 'pilot' to profile")
    # old access token still carries old roles (documented); TTT re-reads live roles from IAM!
    authz_old_token = await ctx.authorize(before["access_token"], "GET", "/ttt/api/pilot/overview")
    # refresh / re-login picks up new roles
    refreshed = await ctx.iam.request("POST", "/auth/refresh", json_body={"refresh_token": before["refresh_token"]}, hops=ctx.hops, note="refresh issues token with new roles")
    claims_after = ttt.verify_jwt_with_jwks(refreshed.json()["access_token"], await ctx.iam.jwks(hops=ctx.hops), ctx.s["iam_issuer"], ctx.s["iam_audience"]) if refreshed.status_code == 200 else {}
    authz_after = await ctx.authorize(refreshed.json()["access_token"], "GET", "/ttt/api/pilot/overview") if refreshed.status_code == 200 else {"allowed": False}
    return {"ok": authz_after.get("allowed", False),
            "roles_before": claims_before.get("roles"), "roles_after_refresh": claims_after.get("roles"),
            "ter_allowed_before": authz_before["allowed"], "ter_allowed_old_token_after_change": authz_old_token["allowed"],
            "ter_allowed_after_refresh": authz_after.get("allowed"),
            "note": "IAM is source of truth; TTT re-reads live roles; new JWTs carry updated roles after refresh. JWT claims themselves are an immutable snapshot until expiry."}


async def _password_reset(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Password reset", "/ttt-api/backoffice/login", "one-click scenario")
    svc = await ctx.service_token()
    email = ttt.synthetic_email("reset")
    created = await ctx.iam.request("POST", "/iam/users", token=svc, json_body={"email": email, "full_name": "Scenario Reset", "profile": "expert", "password": "Sandbox-Old-123!", "status": "active", "send_activation_email": False}, hops=ctx.hops)
    created.raise_for_status()
    tokens = await ctx.login_seed_user(email, "Sandbox-Old-123!")
    await ctx.iam.request("POST", "/auth/forgot-password", json_body={"email": email, "tenant": "ir"}, hops=ctx.hops, note="sends reset email via Mailpit")
    token = await _fetch_mail_token(ctx.s["mailpit_api_url"], email, contains="/reset-password")
    reset = None
    if token:
        reset = await ctx.iam.request("POST", "/auth/reset-password", json_body={"token": token, "new_password": "Sandbox-New-123!"}, hops=ctx.hops, note="consume single-use reset token from email")
    login_new = await ctx.iam.request("POST", "/auth/login", json_body={"email": email, "password": "Sandbox-New-123!", "tenant": "ir"}, hops=ctx.hops, note="login with new password")
    old_refresh = await ctx.iam.request("POST", "/auth/refresh", json_body={"refresh_token": tokens["refresh_token"]}, hops=ctx.hops, note="old sessions revoked after reset")
    return {"ok": bool(token) and reset is not None and reset.status_code == 200 and login_new.status_code == 200,
            "reset_token_retrieved_from_mailpit": bool(token), "reset_status": reset.status_code if reset else None,
            "login_with_new_password": login_new.status_code, "old_refresh_token_status": old_refresh.status_code,
            "note": "reset token is single-use + expiring; passwords hashed; check Mailpit UI"}


async def _first_connection(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("First connection", "/ttt-api/admin/users", "one-click scenario")
    svc = await ctx.service_token()
    email = ttt.synthetic_email("first")
    created = await ctx.iam.request("POST", "/iam/users", token=svc, json_body={"email": email, "full_name": "Scenario First", "profile": "expert", "status": "pending_activation", "send_activation_email": True}, hops=ctx.hops, note="admin creates user; activation email sent via Mailpit")
    created.raise_for_status()
    pending_login = await ctx.iam.request("POST", "/auth/login", json_body={"email": email, "password": "Sandbox-First-123!", "tenant": "ir"}, hops=ctx.hops, note="login before activation -> rejected")
    token = await _fetch_mail_token(ctx.s["mailpit_api_url"], email, contains="/activate")
    activated = None
    if token:
        activated = await ctx.iam.request("POST", "/auth/activate", json_body={"token": token, "password": "Sandbox-First-123!", "full_name": "Scenario First"}, hops=ctx.hops, note="consume activation token; set password; status=active")
    login_after = await ctx.iam.request("POST", "/auth/login", json_body={"email": email, "password": "Sandbox-First-123!", "tenant": "ir"}, hops=ctx.hops, note="first connection login after activation")
    return {"ok": bool(token) and activated is not None and activated.status_code == 200 and login_after.status_code == 200,
            "login_before_activation_status": pending_login.status_code, "activation_token_retrieved_from_mailpit": bool(token),
            "activation_status": activated.status_code if activated else None, "login_after_activation": login_after.status_code}


async def _iam_unavailable(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("IAM unavailable", "/ttt-api/backoffice/login", "one-click scenario")
    prev = ttt.CONFIG.get("iam_available", True)
    ttt.update_config({"iam_available": False})
    try:
        try:
            await ctx.iam.request("POST", "/auth/login", json_body={"email": ctx.s["seed_user_email"], "password": ctx.s["seed_user_password"], "tenant": "ir"}, hops=ctx.hops, note="IAM call short-circuited")
            return {"ok": False, "note": "unexpected success"}
        except ttt.IAMUnavailable:
            ctx.hops.append(ttt.hop(len(ctx.hops) + 1, initiated_by="TTT API Symfony (simulated)", to="TTT Admin frontend", method="POST", url="/ttt-api/backoffice/login", response_status=503, response_body={"detail": "IAM unavailable"}, transport="http", error_handled_by="TTT API Symfony (simulated)"))
            return {"ok": True, "status": 503, "note": "TTT returns 503; no token issued; already-issued tokens remain cryptographically valid until exp but IAM live checks fail closed"}
    finally:
        ttt.update_config({"iam_available": prev})


async def _universe_violation(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Backoffice account attempting to access the application universe", "/ttt-api/authorize", "one-click scenario")
    tokens = await ctx.login_seed_user()
    authz = await ctx.authorize(tokens["access_token"], "GET", "/app/api/me", universe="application")
    return {"ok": not authz["allowed"], "allowed": authz["allowed"], "universe": authz["universe"], "kind": authz["claims"].get("kind"),
            "note": "Backoffice identity != business account; business app accounts live OUTSIDE IAM; TTT decides; 403"}


async def _service_account_by_aptitude(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Service account retrieving users by aptitude", "/iam/users/by-aptitude/expert", "one-click scenario")
    svc_admin = await ctx.service_token()
    created = await ctx.iam.request("POST", "/iam/service-accounts", token=svc_admin, json_body={"name": f"scenario-sa-{ttt.synthetic_email('sa').split('@')[0][-8:]}", "scopes": ["users:read-by-aptitude"], "tenant": "ir"}, hops=ctx.hops, note="create authorized service account")
    created.raise_for_status()
    sa = created.json()
    token_resp = await ctx.iam.request("POST", "/auth/service-accounts/token", json_body={"client_id": sa["client_id"], "client_secret": sa["client_secret"]}, hops=ctx.hops, note="service account authentication (client credentials)")
    sa_token = token_resp.json().get("access_token")
    ok_resp = await ctx.iam.request("GET", "/iam/users/by-aptitude/expert", token=sa_token, params={"tenant": "ir"}, hops=ctx.hops, note="authorized service account retrieves users by aptitude")
    # unauthorized service account
    bad_created = await ctx.iam.request("POST", "/iam/service-accounts", token=svc_admin, json_body={"name": f"scenario-bad-{ttt.synthetic_email('bad').split('@')[0][-8:]}", "scopes": ["something:else"], "tenant": "ir"}, hops=ctx.hops, note="create service account WITHOUT scope")
    bad_created.raise_for_status()
    bad = bad_created.json()
    bad_token_resp = await ctx.iam.request("POST", "/auth/service-accounts/token", json_body={"client_id": bad["client_id"], "client_secret": bad["client_secret"]}, hops=ctx.hops)
    bad_resp = await ctx.iam.request("GET", "/iam/users/by-aptitude/expert", token=bad_token_resp.json().get("access_token"), params={"tenant": "ir"}, hops=ctx.hops, note="unauthorized service account -> 403")
    users = ok_resp.json() if ok_resp.status_code == 200 else []
    return {"ok": ok_resp.status_code == 200 and bad_resp.status_code == 403,
            "users_found": len(users), "sample": [{"email": u["email"], "roles": u["roles"]} for u in users[:3]],
            "authorized_status": ok_resp.status_code, "unauthorized_status": bad_resp.status_code,
            "note": "IAM returns identities+roles; TTT keeps assignments; only scope-checked service accounts may query"}


async def _aptitude_removal_referenced(ctx: _Ctx) -> dict:
    ctx.synthetic_frontend_hop("Attempted removal of an aptitude still referenced by TTT business assignments", "/ttt-api/admin/profiles/{id}/roles", "one-click scenario")
    svc = await ctx.service_token()
    profile = await ctx.iam.request("GET", "/iam/profiles/expert", token=svc, hops=ctx.hops, note="read current profile roles from IAM")
    profile.raise_for_status()
    current = profile.json()["roles"]
    new_roles = [r for r in current if r != "expert"]
    refs = ttt.assignments_referencing("expert")
    # simulate the TTT-level guard (same logic as /ttt-api/admin passthrough)
    if refs:
        ctx.hops.append(ttt.hop(len(ctx.hops) + 1, initiated_by="TTT API Symfony (simulated)", to="TTT Admin frontend", method="PUT", url="/ttt-api/admin/profiles/expert/roles", response_status=409, response_body={"detail": "aptitude still referenced by TTT business assignments", "aptitude": "expert", "assignments": refs}, transport="http", permission_checked_by="TTT API Symfony (simulated)", error_handled_by="TTT API Symfony (simulated)", note="TTT blocks change; IAM is NOT called"))
        return {"ok": True, "status": 409, "current_roles": current, "attempted_roles": new_roles, "referencing_assignments": refs, "iam_called": False, "note": "IAM does not know business assignments; TTT enforces this rule (TTT-430)"}
    return {"ok": False, "note": "no referencing assignments found"}


_HANDLERS = {
    "successful-backoffice-login": _successful_login,
    "invalid-credentials": _invalid_credentials,
    "expired-access-token-refresh": _expired_access_token_refresh,
    "invalid-revoked-refresh-token": _invalid_revoked_refresh,
    "insufficient-permissions-403": _insufficient_permissions,
    "invalid-authentication-401": _invalid_authentication,
    "disabled-iam-user": _disabled_user,
    "profile-modification-role-propagation": _profile_modification,
    "password-reset": _password_reset,
    "first-connection": _first_connection,
    "iam-unavailable": _iam_unavailable,
    "backoffice-universe-violation": _universe_violation,
    "service-account-users-by-aptitude": _service_account_by_aptitude,
    "aptitude-removal-referenced-by-ttt": _aptitude_removal_referenced,
}


def _json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:  # noqa: BLE001
        return resp.text


async def _fetch_mail_token(mailpit_api: str, recipient: str, *, contains: str) -> str | None:
    """Read the synthetic email from local Mailpit and extract the ?token= value."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(f"{mailpit_api}/api/v1/messages", params={"limit": 50})
            r.raise_for_status()
            msgs = r.json().get("messages", [])
            for m in msgs:
                tos = [a.get("Address", "").lower() for a in m.get("To", [])]
                if recipient.lower() not in tos:
                    continue
                mid = m.get("ID")
                full = await client.get(f"{mailpit_api}/api/v1/message/{mid}")
                full.raise_for_status()
                body = full.json()
                text = (body.get("Text") or "") + "\n" + (body.get("HTML") or "")
                if contains not in text:
                    continue
                mtok = re.search(r"[?&]token=([A-Za-z0-9_\-]+)", text)
                if mtok:
                    return mtok.group(1)
    except Exception:  # noqa: BLE001
        return None
    return None
