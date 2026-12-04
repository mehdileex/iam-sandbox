# Architecture

## Goal

A fully local, working IAM sandbox for **TTT-430 (Gestion des rôles Backoffice)**. Educational fidelity over
production hardening. Simplicity over microservices. No external services.

## Components (3 containers)

```
┌────────────────────────┐      HTTP (same origin)       ┌──────────────────────────────┐      HTTP       ┌────────────────────────┐
│ TTT Admin frontend     │ ───────────────────────────▶ │ TTT API Symfony              │ ──────────────▶ │ IAM Python             │
│ (static SPA, no build) │                              │ (SIMULATED adapter, FastAPI) │                 │ (FastAPI+SQLAlchemy)   │
│                        │                              │                              │                 │                        │
│ - scenarios            │   records sanitized hops     │ - validate JWT RS256/JWKS    │  RS256 JWT +    │ - users/profiles/roles │
│ - JWT decoder          │                              │ - check permissions (TTT)    │  JWKS           │ - tenants              │
│ - HTTP inspector       │                              │ - own business assignments   │                 │ - service accounts     │
│ - management CRUD      │                              │ - forward identity calls     │                 │ - refresh rotation     │
└────────────────────────┘                              │ - latency/failure injection  │                 │ - reset/activation     │
                                                        │ - scenario runner            │  SMTP           │ - SMTP email sending   │
                                                        └──────────────────────────────┘ ──────────────▶ ├────────────────────────┤
                                                                                                         │ Mailpit (local mail)   │
                                                                                                         └────────────────────────┘
```

- **IAM Python** (`iam/`, port 8000): the only writer of identity data. SQLite. No outbound network except local SMTP.
- **TTT API Symfony (simulated)** (`ttt-api/`, port 8001): adapter. **Not** the real Symfony; see `docs/ttt-integration.md`.
  It serves the frontend statically at `/`. It calls IAM over HTTP with a service-account token.
- **Frontend** (`ttt-api/app/static/`): vanilla JS SPA. Actor: **TTT Admin frontend**.
- **Mailpit** (ports 8025 UI / 1025 SMTP): captures all email. No external delivery.

## Boundary: what lives where (TTT-430)

| Concern | IAM (Python) | TTT (Symfony / simulated) | Frontend |
|---|---|---|---|
| Backoffice identity (email, name, status) | **source of truth** | reads via IAM | displays |
| Single IAM profile per user | **source of truth** | reads | manages via IAM admin |
| Roles & aptitudes | **source of truth** (on profiles) | reads live roles | displays |
| JWT issuing & signing | **yes** (RS256) | no | no |
| JWT validation | key source (JWKS) | **yes** (local, RS256) | inspects only |
| Password storage | **yes** (bcrypt) | no | no |
| Refresh token storage/revocation | **yes** | no | holds opaque token |
| Service accounts | **yes** | uses `ttt-api` SA | no |
| **Endpoint authorization** | **no** | **yes** (permission map) | no |
| **Business assignments** | **no** | **yes** (TTT store) | no |
| **Business application accounts** | **no (outside IAM)** | TTT apps own them | no |

## Data model (SQLite via SQLAlchemy)

- `tenants` (id, slug, name, kind; seeded `ir`, kind=`ir`)
- `roles` (name, label, description, `is_aptitude`)
- `profiles` (tenant_id, slug, name, description) + `profile_roles` (many-to-many)
- `users` (tenant_id, email, full_name, password_hash, kind=`backoffice`, status, **profile_id NOT NULL** — exactly one profile)
  - status: `pending_activation` | `active` | `disabled`
- `service_accounts` (client_id, secret_hash, scopes JSON, active)
- `refresh_tokens` (user_id, family_id, token_hash, issued_at, expires_at, revoked_at, replaced_by)
- `one_time_tokens` (kind `password_reset`|`activation`, token_hash, expires_at, used_at)

**No user→role table exists.** Roles are only on profiles. This is enforced by schema.

## Tokens

- **Access token**: real **RS256 JWT**. `kid`, `iss`, `aud`, `sub`, `tid`, `kind`, `roles`, `email`, `name`,
  `profile`, `scope`, `iat`, `nbf`, `exp`, `jti`. TTL configurable (default 900s).
- **Refresh token**: opaque random; **stored SHA-256 hashed**; **rotation** on use; old revoked; reuse rejected;
  revoked on logout/reset/deactivate.
- **One-time tokens** (reset/activation): random; hashed; expiring; single-use.
- RSA keypair generated at startup under `/data/keys`; **JWKS** + PEM public key served; no private key exposure.

## Request pipeline (simulated TTT authenticator)

```
frontend → TTT API /ttt-api/authorize
        1. extract Bearer
        2. verify JWT RS256 against IAM JWKS (kid), iss, aud, exp          [JWT validated by TTT]
        3. universe check (backoffice vs application)                       [TTT]
        4. re-fetch live user from IAM; require status=active; live roles   [IAM source of truth]
        5. permission map match; required roles                             [permission checked by TTT]
        6. allowed / 401 / 403 / 503                                        [error handled by TTT]
```
IAM **never** returns allow/deny for application endpoints; it only supplies identity + roles.

## Exchange inspector

Every scenario records **hops**: `initiated_by`, `to`, `transport`, sanitized `request`/`response`, `status`,
`duration_ms`, `note`, `jwt_validated_by`, `permission_checked_by`, `error_handled_by`.
Sanitizer redacts `password`, `client_secret`, `secret*`, `*token`, `authorization`, JWT regex, `*_hash`, …
Frontend keeps its own log for direct calls. Logging on services applies the same redaction.

## Configurable knobs

- IAM env: `ACCESS_TOKEN_TTL_SECONDS` (900), `REFRESH_TOKEN_TTL_SECONDS`, `RESET_TOKEN_TTL_SECONDS`,
  `ACTIVATION_TOKEN_TTL_SECONDS`, `ISSUER`, `AUDIENCE`, `KEY_ID`, `PRIVATE_KEY_PEM`, SMTP, seeds.
- IAM runtime: `PUT /auth/config` (access/refresh TTL).
- TTT runtime: `PUT /ttt-api/config` (`latency_ms`, `iam_available`, `iam_failure_mode`, `simulated_timeout_ms`).
- TTT permission map (in-code default; exposed read-only at `/ttt-api/permission-map`).

## Simplicity choices

Single process per service, sync SQLAlchemy, SQLite, no ORM-less raw SQL, no message bus, no Redis,
no external IdP, no build step for the frontend, no real Symfony (adapter instead), seed data on startup.
