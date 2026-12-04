# iam-sandbox

A **fully working local IAM sandbox** inspired by **TTT-430 — Gestion des rôles Backoffice**, built to
understand, experiment with and validate the complete authentication & authorization lifecycle *before*
integrating the real Python IAM maintained by Christophe.

This is a **working simulation**, not a set of static mocks. Every endpoint really reads/writes SQLite,
issues **real RSA-signed JWTs (RS256)**, rotates refresh tokens, sends real (local) email, and enforces
the TTT-430 business rules. **All data is synthetic. Nothing external is contacted.**

---

## Stack (minimal, no external services)

- **IAM Python**: FastAPI + SQLAlchemy + SQLite (`iam/`), real RS256 JWTs + JWKS, bcrypt password hashing, SMTP email.
- **TTT API Symfony — simulated adapter** (`ttt-api/`): lightweight FastAPI service standing in for the real
  Symfony TTT API; validates JWTs (RS256/JWKS from IAM), checks permissions (TTT-owned), owns business
  assignments, forwards identity calls to IAM, records sanitized HTTP exchanges, runs one-click scenarios.
- **Visual playground** (`ttt-api/app/static/`): lightweight polished **dark-mode** single-page app. No build step.
- **Mailpit**: local mail capture for password-reset + account-activation emails.
- **Docker Compose**: 3 services, tiny footprint, everything bound to `127.0.0.1`. SQLite in a named volume.

```
 TTT Admin frontend  ──HTTP──▶  TTT API Symfony (simulated)  ──HTTP──▶  IAM Python  ──SMTP──▶ Mailpit
   (this playground)              validates JWT · checks perms             source of truth        local mail
                                  owns business assignments               RS256 JWT · roles
```

### Clearly documented path to the real Symfony API
The simulated TTT adapter is a single service (`ttt-api/`) with a documented contract
(`docs/iam-contract.md`). Replace it with the real Symfony TTT API by pointing the frontend at it and
implementing the same `/ttt-api/*` shape, or wire Symfony directly to IAM. See
[docs/ttt-integration.md](docs/ttt-integration.md). **No real Christophe endpoint paths/claims are invented.**

---

## Start (one command)

```bash
cd iam-sandbox
docker compose up -d --build
```

Then open:

| What | URL |
|---|---|
| **Visual playground (dark mode)** | http://localhost:8001/ |
| **IAM Python Swagger/OpenAPI** | http://localhost:8000/docs |
| **TTT API (simulated) Swagger/OpenAPI** | http://localhost:8001/docs |
| **Mailpit (captured emails)** | http://localhost:8025 |
| **JWKS** | http://localhost:8000/.well-known/jwks.json |
| **OpenAPI JSON** | http://localhost:8000/openapi.json |

Stop: `docker compose down` · wipe data: `docker compose down -v`

---

## Run automated integration tests

```bash
make test            # inside Docker (52 tests)
# or against a running stack from the host:
pip install pytest httpx
make test-local
```

---

## Test credentials (SYNTHETIC — local sandbox only)

**Dedicated IR tenant:** `ir`

| Actor | Email / client | Secret | Profile | Roles |
|---|---|---|---|---|
| IAM admin | `admin@ir.example` | `Sandbox-Admin-123!` | `iam-admin` | `iam_admin`, `perimeter_administrator` |
| Backoffice expert | `expert@ir.example` | `Sandbox-User-123!` | `expert` | `expert` |
| Backoffice pilot | `pilot@ir.example` | `Sandbox-User-123!` | `pilot` | `pilot` |
| Service account | `ttt-api` (client_id) | `synthetic-ttt-api-secret` | — | scopes `iam:users:read`, `users:read-by-aptitude`, `iam:admin` |

**Aptitude roles** (TTT-430): `expert`, `appointment_handler`, `conversation_manager`, `pilot`, `perimeter_administrator`.
**Roles are inherited from the single IAM profile; never assigned directly to users.**

Login example:

```bash
curl -s -X POST http://localhost:8000/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"expert@ir.example","password":"Sandbox-User-123!","tenant":"ir"}'
```

---

## Authentication lifecycle (all implemented + tested)

| Flow | Endpoint |
|---|---|
| Login (email + password) | `POST /auth/login` |
| Access token w/ roles (RS256) | returned by login/refresh; verify via JWKS |
| **Refresh token rotation** | `POST /auth/refresh` (old token revoked; reuse rejected) |
| **Logout + revocation** | `POST /auth/logout`, `POST /auth/logout-all` |
| Public key / **JWKS** | `GET /.well-known/jwks.json`, `GET /auth/jwks`, `GET /auth/public-key` |
| **Forgot password** | `POST /auth/forgot-password` (email → Mailpit; never reveals existence) |
| **Password reset** | `POST /auth/reset-password` (single-use, expiring; sessions revoked) |
| **First connection / activation** | admin creates `pending_activation` → email → `POST /auth/activate` (alias `/auth/first-connection`) |
| User create / update / deactivate | `POST /iam/users`, `PATCH /iam/users/{id}`, `POST /iam/users/{id}/deactivate` |
| Profile assignment | `PUT /iam/users/{id}/profile` (exactly one profile) |
| Role retrieval | `GET /iam/users/{id}/roles`, `GET /iam/profiles/{id}/roles`, `GET /auth/me` |
| **Service account auth** | `POST /auth/service-accounts/token` (client_id + client_secret) |
| **User lookup by role** | `GET /iam/users/by-role/{role}` (scope `iam:users:read`) |
| **User lookup by aptitude** | `GET /iam/users/by-aptitude/{aptitude}` (scope `users:read-by-aptitude`) |

**Access token lifetime:** `ACCESS_TOKEN_TTL_SECONDS` (env), default **900s = 15 min**, plus runtime
`PUT /auth/config {access_token_ttl_seconds}` (admin). Refresh: `REFRESH_TOKEN_TTL_SECONDS`.

See **[docs/iam-contract.md](docs/iam-contract.md)** for the full contract and JWT claims.

---

## TTT-430 business rules implemented

- **Dedicated IR tenant** (`ir`); multi-tenant capable.
- **IAM users, profiles, roles, service accounts.**
- **Each Backoffice user has exactly one IAM profile.**
- **Roles inherited from profiles, not assigned directly to users.**
- **IAM is the source of truth for Backoffice identities and roles.**
- **Business application accounts remain OUTSIDE IAM.**
- **Aptitude roles:** expert, appointment handler, conversation manager, pilot, perimeter administrator.
- **Authorized service accounts can retrieve users by aptitude.**
- **Business assignments and endpoint authorization stay in TTT, not IAM** — including blocking aptitude
  removal when TTT business assignments reference it (scenario `aptitude-removal-referenced-by-ttt`).

---

## Visual playground

Dark-mode UI with tabs: **Scenarios · Login simulator · HTTP inspector · Endpoint authorization · Password reset ·
Users · Profiles · Roles · Tenants · Service accounts · Settings · Docs**.

- **JWT decoder**: header/claims/signature, roles, **expiration countdown**, exp/iat.
- **Refresh + logout** controls. **Password reset** simulation. **Endpoint authorization** simulator.
- **Real-time HTTP inspector**: sanitized request/response, headers, status, duration, and which component
  **initiates**, **validates JWT**, **checks permissions**, **handles errors**.
- **Actor chain**: TTT Admin frontend → TTT API Symfony → IAM Python.
- **Knobs**: artificial latency, access-token TTL, simulated IAM failure (`iam_available=false`, `error_500`, `timeout`).

### One-click scenarios (14, all reproducible + tested)

1. `successful-backoffice-login`
2. `invalid-credentials`
3. `expired-access-token-refresh`
4. `invalid-revoked-refresh-token`
5. `insufficient-permissions-403`
6. `invalid-authentication-401`
7. `disabled-iam-user`
8. `profile-modification-role-propagation`
9. `password-reset`
10. `first-connection`
11. `iam-unavailable`
12. `backoffice-universe-violation`
13. `service-account-users-by-aptitude`
14. `aptitude-removal-referenced-by-ttt`

`POST /ttt-api/scenarios/{name}` returns `{ok, result, exchanges}` (sanitized hops).

---

## Security & hygiene

- Real **RSA 2048 keypair** generated at startup into `/data/keys` (or `PRIVATE_KEY_PEM`); only the public key is served (JWKS).
- **bcrypt** password hashing; opaque **hashed** refresh + one-time tokens (SHA-256); secrets never returned (service-account secret returned once at creation).
- **Logs redact** credentials/tokens; exchange inspector sanitizes; synthetic accounts only.
- Services bound to `127.0.0.1`; no production dependencies; no external network.

---

## Docs

- [docs/architecture.md](docs/architecture.md)
- [docs/sequences.md](docs/sequences.md) — Mermaid sequence diagrams for every flow
- [docs/epic-mapping.md](docs/epic-mapping.md) — mapping to TTT-430 + 16 tickets
- [docs/iam-contract.md](docs/iam-contract.md) — simulated API contract (NOT Christophe's real contract)
- [docs/assumptions.md](docs/assumptions.md) — confirmed epic requirements vs unverified assumptions
- [docs/ttt-integration.md](docs/ttt-integration.md) — TTT integration preparation (read-only inspection checklist; TTT-431…TTT-446)
