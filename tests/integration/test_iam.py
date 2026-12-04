"""Integration tests for IAM Python service."""
from __future__ import annotations

import re
import time

from conftest import SEED_USER, login  # noqa: E402

RESET_PW = "Sandbox-Reset-123!"


def test_health(iam):
    r = iam.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_jwks_rs256(iam):
    r = iam.get("/.well-known/jwks.json")
    assert r.status_code == 200
    keys = r.json()["keys"]
    assert keys and keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256" and keys[0]["kid"]
    assert keys[0]["n"] and keys[0]["e"]
    pk = iam.get("/auth/public-key").json()
    assert "BEGIN PUBLIC KEY" in pk["public_key_pem"]


def test_openapi(iam):
    r = iam.get("/openapi.json")
    assert r.status_code == 200 and r.json()["openapi"].startswith("3.")


def test_login_success_claims(iam):
    tokens = login(iam, *SEED_USER)
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == 900  # default 15 min
    user = tokens["user"]
    assert user["kind"] == "backoffice" and user["status"] == "active"
    assert "expert" in user["roles"]
    assert user["profile_slug"] == "expert"  # roles inherited from profile
    # JWT payload inspection
    payload = tokens["access_token"].split(".")[1]
    import base64, json
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    assert claims["iss"] == "iam-sandbox" and claims["aud"] == "ttt"
    assert claims["kind"] == "backoffice_user" and claims["roles"] == ["expert"]
    assert claims["exp"] - claims["iat"] == 900
    assert claims["tid"] and claims["sub"] and claims["jti"]


def test_invalid_credentials(iam):
    r = iam.post("/auth/login", json={"email": SEED_USER[0], "password": "wrong", "tenant": "ir"})
    assert r.status_code == 401
    r = iam.post("/auth/login", json={"email": "nobody@ir.example", "password": "x" * 10, "tenant": "ir"})
    assert r.status_code == 401


def test_refresh_rotation_and_revocation(iam):
    tokens = login(iam, *SEED_USER)
    old_refresh = tokens["refresh_token"]
    r = iam.post("/auth/refresh", json={"refresh_token": old_refresh})
    assert r.status_code == 200, r.text
    new = r.json()
    assert new["refresh_token"] != old_refresh
    # old refresh token now revoked (rotation) -> reuse detected
    r2 = iam.post("/auth/refresh", json={"refresh_token": old_refresh})
    assert r2.status_code == 401
    # new one works
    r3 = iam.post("/auth/refresh", json={"refresh_token": new["refresh_token"]})
    assert r3.status_code == 200


def test_invalid_refresh_token(iam):
    assert iam.post("/auth/refresh", json={"refresh_token": "nope"}).status_code == 401


def test_logout_revokes(iam):
    tokens = login(iam, *SEED_USER)
    r = iam.post("/auth/logout", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 200 and r.json()["revoked"] is True
    assert iam.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_me_requires_valid_token(iam):
    assert iam.get("/auth/me").status_code == 401
    assert iam.get("/auth/me", headers={"authorization": "Bearer garbage"}).status_code == 401
    tokens = login(iam, *SEED_USER)
    r = iam.get("/auth/me", headers={"authorization": f"Bearer {tokens['access_token']}"})
    assert r.status_code == 200


def test_disabled_user(iam, admin_headers):
    email = _uniq("scenario-disabled")
    created = iam.post("/iam/users", headers=admin_headers, json={
        "email": email, "full_name": "Disabled Test", "profile": "expert",
        "password": "Sandbox-Scenario-123!", "status": "active", "send_activation_email": False})
    assert created.status_code == 201, created.text
    uid = created.json()["id"]
    tokens = login(iam, email, "Sandbox-Scenario-123!")
    r = iam.post(f"/iam/users/{uid}/deactivate", headers=admin_headers)
    assert r.status_code == 200 and r.json()["status"] == "disabled"
    # existing access token rejected
    assert iam.get("/auth/me", headers={"authorization": f"Bearer {tokens['access_token']}"}).status_code in (401, 403)
    # refresh rejected
    assert iam.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code in (401, 403)
    # login rejected
    assert iam.post("/auth/login", json={"email": email, "password": "Sandbox-Scenario-123!", "tenant": "ir"}).status_code in (401, 403)
    # re-activate
    r = iam.post(f"/iam/users/{uid}/activate", headers=admin_headers)
    assert r.json()["status"] == "active"


def test_user_update(iam, admin_headers):
    email = _uniq("scenario-update")
    created = iam.post("/iam/users", headers=admin_headers, json={"email": email, "full_name": "Old", "profile": "expert", "password": "Sandbox-Scenario-123!", "status": "active", "send_activation_email": False})
    uid = created.json()["id"]
    r = iam.patch(f"/iam/users/{uid}", headers=admin_headers, json={"full_name": "New Name"})
    assert r.status_code == 200 and r.json()["full_name"] == "New Name"
    r = iam.get(f"/iam/users/{uid}/roles", headers=admin_headers)
    assert r.json() == ["expert"]


def test_exactly_one_profile_and_role_inheritance(iam, admin_headers):
    # profiles
    profs = iam.get("/iam/profiles", headers=admin_headers).json()
    expert = next(p for p in profs if p["slug"] == "expert")
    assert "expert" in expert["roles"]
    email = _uniq("scenario-profile")
    created = iam.post("/iam/users", headers=admin_headers, json={"email": email, "profile": expert["id"], "password": "Sandbox-Scenario-123!", "status": "active", "send_activation_email": False})
    uid = created.json()["id"]
    assert created.json()["profile_id"] == expert["id"]
    # user has no direct role assignment endpoint; roles come from profile
    tokens = login(iam, email, "Sandbox-Scenario-123!")
    assert tokens["user"]["roles"] == ["expert"]
    # change profile -> roles propagate
    pilot = next(p for p in profs if p["slug"] == "pilot")
    r = iam.put(f"/iam/users/{uid}/profile", headers=admin_headers, json={"profile": pilot["id"]})
    assert r.json()["roles"] == ["pilot"]
    tokens = login(iam, email, "Sandbox-Scenario-123!")
    assert tokens["user"]["roles"] == ["pilot"]


def test_profile_role_modification_propagation(iam, admin_headers):
    profs = iam.get("/iam/profiles", headers=admin_headers).json()
    slug = "scenario-propagation"
    created = iam.post("/iam/profiles", headers=admin_headers, json={"slug": slug, "name": "Scenario", "roles": ["expert"], "tenant": "ir"})
    if created.status_code == 409:
        p = next(p for p in profs if p["slug"] == slug)
    else:
        p = created.json()
    pid = p["id"]
    r = iam.put(f"/iam/profiles/{pid}/roles", headers=admin_headers, json={"roles": ["expert", "pilot"]})
    assert r.status_code == 200 and set(r.json()["roles"]) == {"expert", "pilot"}


def test_service_account_auth_and_scope(iam, service_headers):
    r = iam.post("/auth/service-accounts/token", json={"client_id": "ttt-api", "client_secret": "wrong"})
    assert r.status_code == 401
    # service account token kind
    r = iam.get("/iam/users/by-aptitude/expert", headers=service_headers, params={"tenant": "ir"})
    assert r.status_code == 200
    users = r.json()
    assert any(u["email"] == "expert@ir.example" for u in users)
    assert all("expert" in u["roles"] for u in users)
    assert all(u["status"] == "active" for u in users)
    # by-role
    r = iam.get("/iam/users/by-role/pilot", headers=service_headers, params={"tenant": "ir"})
    assert r.status_code == 200 and any("pilot" in u["roles"] for u in r.json())


def test_service_account_scope_required(iam, admin_headers):
    created = iam.post("/iam/service-accounts", headers=admin_headers, json={"name": "noscope", "scopes": ["other"], "tenant": "ir"})
    sa = created.json()
    tok = iam.post("/auth/service-accounts/token", json={"client_id": sa["client_id"], "client_secret": sa["client_secret"]}).json()["access_token"]
    r = iam.get("/iam/users/by-aptitude/expert", headers={"authorization": f"Bearer {tok}"}, params={"tenant": "ir"})
    assert r.status_code == 403


def test_iam_admin_required(iam):
    tokens = login(iam, *SEED_USER)
    r = iam.get("/iam/users", headers={"authorization": f"Bearer {tokens['access_token']}"})
    assert r.status_code == 403
    assert iam.get("/iam/users").status_code == 401


def test_password_reset_flow(iam, mailpit, admin_headers):
    email = _uniq("scenario-reset")
    iam.post("/iam/users", headers=admin_headers, json={"email": email, "profile": "expert", "password": "Sandbox-Old-123!", "status": "active", "send_activation_email": False})
    tokens = login(iam, email, "Sandbox-Old-123!")
    r = iam.post("/auth/forgot-password", json={"email": email, "tenant": "ir"})
    assert r.status_code == 200
    # unknown email also 200
    assert iam.post("/auth/forgot-password", json={"email": "ghost@ir.example"}).status_code == 200
    token = _fetch_mail_token(mailpit, email, "/reset-password")
    assert token, "reset email not captured in Mailpit"
    r = iam.post("/auth/reset-password", json={"token": token, "new_password": RESET_PW})
    assert r.status_code == 200, r.text
    # single use
    assert iam.post("/auth/reset-password", json={"token": token, "new_password": RESET_PW}).status_code == 400
    # login with new password
    assert login(iam, email, RESET_PW)["token_type"] == "Bearer"
    assert iam.post("/auth/login", json={"email": email, "password": "Sandbox-Old-123!", "tenant": "ir"}).status_code == 401
    # sessions revoked
    assert iam.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_first_connection_activation(iam, mailpit, admin_headers):
    email = _uniq("scenario-first")
    created = iam.post("/iam/users", headers=admin_headers, json={"email": email, "full_name": "First", "profile": "expert", "status": "pending_activation", "send_activation_email": True})
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "pending_activation"
    # cannot login before activation
    assert iam.post("/auth/login", json={"email": email, "password": "Sandbox-First-123!", "tenant": "ir"}).status_code in (401, 403)
    token = _fetch_mail_token(mailpit, email, "/activate")
    assert token, "activation email not captured in Mailpit"
    r = iam.post("/auth/activate", json={"token": token, "password": "Sandbox-First-123!"})
    assert r.status_code == 200, r.text
    # single use
    assert iam.post("/auth/activate", json={"token": token, "password": "Sandbox-First-123!"}).status_code == 400
    # now can login
    assert login(iam, email, "Sandbox-First-123!")["user"]["status"] == "active"


def test_runtime_token_ttl_config(iam, admin_headers):
    r = iam.get("/auth/config", headers=admin_headers)
    assert r.status_code == 200 and r.json()["access_token_ttl_seconds"] == 900
    r = iam.put("/auth/config", headers=admin_headers, json={"access_token_ttl_seconds": 60})
    assert r.json()["access_token_ttl_seconds"] == 60
    tokens = login(iam, *SEED_USER)
    assert tokens["expires_in"] == 60
    iam.put("/auth/config", headers=admin_headers, json={"access_token_ttl_seconds": 900})


def test_expired_access_token(iam, admin_headers):
    iam.put("/auth/config", headers=admin_headers, json={"access_token_ttl_seconds": 1})
    try:
        tokens = login(iam, *SEED_USER)
        time.sleep(1.3)
        r = iam.get("/auth/me", headers={"authorization": f"Bearer {tokens['access_token']}"})
        assert r.status_code == 401
        # refresh still works
        assert iam.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 200
    finally:
        iam.put("/auth/config", headers=admin_headers, json={"access_token_ttl_seconds": 900})


def test_tenant_management(iam, admin_headers):
    tenants = iam.get("/iam/tenants", headers=admin_headers).json()
    assert any(t["slug"] == "ir" and t["kind"] == "ir" for t in tenants)
    slug = _uniq("acme").split("@")[0].lower()
    r = iam.post("/iam/tenants", headers=admin_headers, json={"slug": slug, "name": "Acme", "kind": "customer"})
    assert r.status_code == 201
    assert iam.post("/iam/tenants", headers=admin_headers, json={"slug": slug, "name": "x"}).status_code == 409


def test_role_management_and_protection(iam, admin_headers):
    roles = iam.get("/iam/roles", headers=admin_headers).json()
    names = {r["name"] for r in roles}
    assert {"expert", "appointment_handler", "conversation_manager", "pilot", "perimeter_administrator"} <= names
    aptitudes = {r["name"] for r in roles if r["is_aptitude"]}
    assert {"expert", "appointment_handler", "conversation_manager", "pilot", "perimeter_administrator"} <= aptitudes
    r = iam.post("/iam/roles", headers=admin_headers, json={"name": "scenario_role", "label": "Scenario"})
    rid = r.json()["id"]
    # can delete unreferenced
    assert iam.delete(f"/iam/roles/{rid}", headers=admin_headers).status_code == 200
    # cannot delete referenced role
    expert = next(x for x in roles if x["name"] == "expert")
    assert iam.delete(f"/iam/roles/{expert['id']}", headers=admin_headers).status_code == 409


def test_no_secret_leakage_in_responses(iam):
    tokens = login(iam, *SEED_USER)
    body = tokens
    s = str(body)
    assert "password_hash" not in s and "secret_hash" not in s and "Sandbox-User-123!" not in s


def _fetch_mail_token(mailpit, recipient, contains, retries=20):  # noqa: ANN001, ANN201
    for _ in range(retries):
        r = mailpit.get("/api/v1/messages", params={"limit": 50})
        if r.status_code == 200:
            for m in r.json().get("messages", []):
                tos = [a.get("Address", "").lower() for a in m.get("To", [])]
                if recipient.lower() not in tos:
                    continue
                full = mailpit.get(f"/api/v1/message/{m['ID']}").json()
                text = (full.get("Text") or "") + "\n" + (full.get("HTML") or "")
                if contains in text:
                    mtok = re.search(r"[?&]token=([A-Za-z0-9_\-]+)", text)
                    if mtok:
                        return mtok.group(1)
        time.sleep(0.25)
    return None


def _uniq(prefix):
    import uuid
    return f"{prefix}-{uuid.uuid4().hex[:8]}@ir.example"
