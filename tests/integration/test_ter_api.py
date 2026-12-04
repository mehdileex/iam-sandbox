"""Integration tests for the simulated TTT API Symfony adapter + scenarios."""
from __future__ import annotations

from conftest import SEED_USER, login  # noqa: E402

EXPECTED_SCENARIOS = {
    "successful-backoffice-login", "invalid-credentials", "expired-access-token-refresh",
    "invalid-revoked-refresh-token", "insufficient-permissions-403", "invalid-authentication-401",
    "disabled-iam-user", "profile-modification-role-propagation", "password-reset",
    "first-connection", "iam-unavailable", "backoffice-universe-violation",
    "service-account-users-by-aptitude", "aptitude-removal-referenced-by-ttt",
}


def test_health_and_frontend(ttt):
    assert ttt.get("/ttt-api/health").json()["status"] == "ok"
    r = ttt.get("/")
    assert r.status_code == 200 and "iam-sandbox" in r.text
    assert ttt.get("/docs").status_code == 200


def test_config_knobs(ttt):
    cfg = ttt.get("/ttt-api/config").json()
    assert "latency_ms" in cfg and "iam_available" in cfg and "iam_failure_mode" in cfg
    r = ttt.put("/ttt-api/config", json={"latency_ms": 10})
    assert r.json()["latency_ms"] == 10
    ttt.put("/ttt-api/config", json={"latency_ms": 0})


def test_backoffice_login_sanitized_exchanges(ttt):
    r = ttt.post("/ttt-api/backoffice/login", json={"email": SEED_USER[0], "password": SEED_USER[1], "tenant": "ir"})
    assert r.status_code == 200
    body = r.json()
    assert body["result"]["access_token"]
    hops = body["exchanges"]
    assert hops
    dumped = str(hops)
    assert SEED_USER[1] not in dumped  # password redacted
    # actual access token value redacted in recorded hops
    assert body["result"]["access_token"] not in dumped
    assert any(h["to"] == "IAM Python" for h in hops)
    assert any(h["initiated_by"] == "TTT Admin frontend" for h in hops)


def _token(iam):  # noqa: ANN001, ANN201
    return login(iam, *SEED_USER)["access_token"]


def test_authorize_allowed_and_denied(ttt, iam):
    token = _token(iam)
    r = ttt.post("/ttt-api/authorize", json={"token": token, "method": "GET", "endpoint": "/ttt/api/expertises"})
    assert r.json()["allowed"] is True  # expert has the 'expert' aptitude
    r = ttt.post("/ttt-api/authorize", json={"token": token, "method": "GET", "endpoint": "/ttt/api/appointments"})
    assert r.json()["allowed"] is False  # expert lacks appointment_handler


def test_authorize_permission_403(ttt, iam):
    token = _token(iam)
    r = ttt.post("/ttt-api/authorize", json={"token": token, "method": "GET", "endpoint": "/ttt/api/users"})
    d = r.json()
    assert d["allowed"] is False and d["status"] == 403 and d["code"] == "insufficient_permissions"
    steps = {s["step"]: s for s in d["steps"]}
    assert steps["jwt"]["ok"] and steps["permission"]["ok"] is False
    assert steps["permission"]["by"] == "TTT API Symfony"


def test_authorize_invalid_authentication_401(ttt):
    r = ttt.post("/ttt-api/authorize", json={"token": "garbage", "method": "GET", "endpoint": "/ttt/api/backoffice/dashboard"})
    d = r.json()
    assert d["allowed"] is False and d["status"] == 401 and d["code"] == "invalid_authentication"


def test_authorize_jwt_validated_by_ter_not_iam(ttt, iam):
    token = _token(iam)
    d = ttt.post("/ttt-api/authorize", json={"token": token, "method": "GET", "endpoint": "/ttt/api/backoffice/me"}).json()
    assert d["allowed"] is True
    assert any(h.get("jwt_validated_by") == "TTT API Symfony (simulated)" for h in d["exchanges"])


def test_universe_violation_403(ttt, iam):
    token = _token(iam)
    d = ttt.post("/ttt-api/authorize", json={"token": token, "method": "GET", "endpoint": "/app/api/me", "universe": "application"}).json()
    assert d["allowed"] is False and d["status"] == 403 and d["code"] == "wrong_universe"
    assert d["kind"] == "backoffice_user"


def test_disabled_user_403_or_401(ttt, iam, admin_headers):
    import uuid
    email = f"ttt-disabled-{uuid.uuid4().hex[:8]}@ir.example"
    created = iam.post("/iam/users", headers=admin_headers, json={"email": email, "profile": "expert", "password": "Sandbox-Scenario-123!", "status": "active", "send_activation_email": False})
    uid = created.json()["id"]
    token = login(iam, email, "Sandbox-Scenario-123!")["access_token"]
    iam.post(f"/iam/users/{uid}/deactivate", headers=admin_headers)
    d = ttt.post("/ttt-api/authorize", json={"token": token, "method": "GET", "endpoint": "/ttt/api/backoffice/me"}).json()
    assert d["allowed"] is False


def test_permission_map_exposed(ttt):
    r = ttt.get("/ttt-api/permission-map").json()
    assert "permission_map" in r and "GET /ttt/api/users" in r["permission_map"]


def test_scenarios_list(ttt):
    names = {s["name"] for s in ttt.get("/ttt-api/scenarios").json()["scenarios"]}
    assert names == EXPECTED_SCENARIOS


def test_aptitude_removal_blocked_by_ter(ttt, iam, admin_headers):
    # find seeded 'expert' profile
    profiles = iam.get("/iam/profiles", headers=admin_headers).json()
    expert = next(p for p in profiles if p["slug"] == "expert")
    token = admin_headers["authorization"].removeprefix("Bearer ")
    r = ttt.put(f"/ttt-api/admin/profiles/{expert['id']}/roles", headers=admin_headers, json={"roles": []})
    assert r.status_code == 409, r.text
    d = r.json()
    assert d["detail"] == "aptitude still referenced by TTT business assignments"
    assert d["blocked"][0]["aptitude"] == "expert"
    assert d["note"].startswith("IAM does not know")
    # profile unchanged in IAM
    still = iam.get(f"/iam/profiles/{expert['id']}", headers=admin_headers).json()
    assert "expert" in still["roles"]


def test_business_assignments_live_in_ter(ttt):
    r = ttt.get("/ttt-api/ttt/business-assignments").json()
    assert r["assignments"] and "live in TTT" in r["note"]


def test_iam_unavailable_simulation(ttt, iam):
    # baseline
    assert ttt.post("/ttt-api/backoffice/login", json={"email": SEED_USER[0], "password": SEED_USER[1], "tenant": "ir"}).status_code == 200
    ttt.put("/ttt-api/config", json={"iam_available": False})
    try:
        r = ttt.post("/ttt-api/backoffice/login", json={"email": SEED_USER[0], "password": SEED_USER[1], "tenant": "ir"})
        assert r.status_code == 503
    finally:
        ttt.put("/ttt-api/config", json={"iam_available": True})
    assert ttt.post("/ttt-api/backoffice/login", json={"email": SEED_USER[0], "password": SEED_USER[1], "tenant": "ir"}).status_code == 200


def test_admin_passthrough(ttt, iam, admin_headers):
    r = ttt.get("/ttt-api/admin/users", headers=admin_headers)
    assert r.status_code == 200 and isinstance(r.json()["result"], list)
    assert r.json()["exchanges"]  # exchange inspector data


# ---------------- all 14 scenarios ----------------

def test_scenario_successful_backoffice_login(ttt):
    r = ttt.post("/ttt-api/scenarios/successful-backoffice-login", json={}).json()
    assert r["ok"] and "expert" in r["result"]["roles"]
    assert r["exchanges"]


def test_scenario_invalid_credentials(ttt):
    r = ttt.post("/ttt-api/scenarios/invalid-credentials", json={}).json()
    assert r["ok"] is False and r["result"]["status"] == 401


def test_scenario_expired_access_token_refresh(ttt):
    r = ttt.post("/ttt-api/scenarios/expired-access-token-refresh", json={}).json()
    assert r["ok"] and r["result"]["expired_rejected"] and r["result"]["refresh_status"] == 200
    assert r["result"]["me_after_refresh"] == 200


def test_scenario_invalid_revoked_refresh_token(ttt):
    r = ttt.post("/ttt-api/scenarios/invalid-revoked-refresh-token", json={}).json()
    assert r["ok"] and r["result"]["unknown_token_status"] == 401 and r["result"]["revoked_reuse_status"] == 401


def test_scenario_insufficient_permissions(ttt):
    r = ttt.post("/ttt-api/scenarios/insufficient-permissions-403", json={}).json()
    assert r["ok"] and r["result"]["allowed"] is False


def test_scenario_invalid_authentication(ttt):
    r = ttt.post("/ttt-api/scenarios/invalid-authentication-401", json={}).json()
    assert r["ok"] and r["result"]["iam_me_status"] == 401


def test_scenario_disabled_iam_user(ttt):
    r = ttt.post("/ttt-api/scenarios/disabled-iam-user", json={}).json()
    assert r["ok"], r
    assert r["result"]["me_after_disable"] in (401, 403) and r["result"]["refresh_after_disable"] in (401, 403)


def test_scenario_profile_modification(ttt):
    r = ttt.post("/ttt-api/scenarios/profile-modification-role-propagation", json={}).json()
    assert r["ok"], r
    assert "pilot" in (r["result"]["roles_after_refresh"] or [])


def test_scenario_password_reset(ttt):
    r = ttt.post("/ttt-api/scenarios/password-reset", json={}).json()
    assert r["ok"], r
    assert r["result"]["reset_token_retrieved_from_mailpit"]


def test_scenario_first_connection(ttt):
    r = ttt.post("/ttt-api/scenarios/first-connection", json={}).json()
    assert r["ok"], r
    assert r["result"]["login_after_activation"] == 200


def test_scenario_iam_unavailable(ttt):
    r = ttt.post("/ttt-api/scenarios/iam-unavailable", json={}).json()
    assert r["ok"] and r["result"]["status"] == 503
    # restored
    assert ttt.get("/ttt-api/health").status_code == 200


def test_scenario_universe_violation(ttt):
    r = ttt.post("/ttt-api/scenarios/backoffice-universe-violation", json={}).json()
    assert r["ok"] and r["result"]["allowed"] is False


def test_scenario_service_account_by_aptitude(ttt):
    r = ttt.post("/ttt-api/scenarios/service-account-users-by-aptitude", json={}).json()
    assert r["ok"], r
    assert r["result"]["authorized_status"] == 200 and r["result"]["unauthorized_status"] == 403


def test_scenario_aptitude_removal_referenced(ttt):
    r = ttt.post("/ttt-api/scenarios/aptitude-removal-referenced-by-ttt", json={}).json()
    assert r["ok"], r
    assert r["result"]["status"] == 409 and r["result"]["iam_called"] is False
    assert r["result"]["referencing_assignments"]
