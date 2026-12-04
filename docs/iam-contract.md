# Simulated IAM contract

> **This is MY simulated contract, NOT Christophe's real IAM.**
> No real endpoint paths, JWT claims, role mappings or API contracts of the production IAM are known or
> invented. Everything below is explicitly **configurable** in this sandbox and must be re-verified against
> the real IAM. See `docs/assumptions.md`.

Base URL (local): `http://localhost:8000`. OpenAPI: `/docs`, `/openapi.json`.

## Auth model

- **Authorization**: `Bearer <RS256 JWT>`.
- **RS256**, `kid` header. Public keys: `GET /.well-known/jwks.json`, `GET /auth/jwks`, `GET /auth/public-key`.
- `iss` = `ISSUER` (default `iam-sandbox`), `aud` = `AUDIENCE` (default `ttt`).
- Service accounts: `POST /auth/service-accounts/token` → JWT `kind=service_account`, `scope`.

## JWT claims (simulated; NOT Christophe's claims)

| Claim | Meaning |
|---|---|
| `iss` | issuer (configurable) |
| `aud` | audience (configurable) |
| `sub` | user id OR service-account id |
| `tid` | tenant id |
| `kind` | `backoffice_user` \| `service_account` |
| `email`, `name` | user email / name (user tokens) |
| `profile` | profile slug (user tokens) |
| `roles` | inherited roles from profile; or SA scopes |
| `scope` | space-separated scopes (service accounts) |
| `client_id` | service account client id |
| `iat`, `nbf`, `exp`, `jti` | issued-at, not-before, expiry, token id |

**No `user_function`, no real TTT claim names, no production mapping** is asserted. TTT reads `roles` here.

## Authentication endpoints

| Method | Path | Body | Auth | Success |
|---|---|---|---|---|
| POST | `/auth/login` | `{email,password,tenant?}` | – | `{token_type,access_token,refresh_token,expires_in,user}` |
| POST | `/auth/refresh` | `{refresh_token}` | – | rotated pair |
| POST | `/auth/logout` | `{refresh_token}` | – | `{revoked}` |
| POST | `/auth/logout-all` | – | Bearer | `{revoked:n}` |
| GET | `/auth/me` | – | Bearer (user) | `UserBrief` |
| POST | `/auth/forgot-password` | `{email,tenant?}` | – | always 200 |
| POST | `/auth/reset-password` | `{token,new_password}` | – | 200 |
| POST | `/auth/activate` | `{token,password?,full_name?}` | – | 200 |
| POST | `/auth/first-connection` | same as activate | – | 200 |
| POST | `/auth/service-accounts/token` | `{client_id,client_secret}` | – | `{access_token,expires_in,scope}` |
| GET | `/auth/token/introspect` | – | Bearer | `{active,claims}` |
| GET | `/auth/config` | – | iam admin | runtime config |
| PUT | `/auth/config` | `{access_token_ttl_seconds?,refresh_token_ttl_seconds?}` | iam admin | runtime config |
| GET | `/auth/public-key` | – | – | PEM + kid |
| GET | `/.well-known/jwks.json` / `/auth/jwks` | – | – | JWKS |

**Errors**: `401` invalid authentication/credentials/token; `403` disabled/not-activated/insufficient/`user_disabled`;
`404` not found; `409` conflict; `422` validation; `400` bad token state. No secrets in error bodies.

## IAM administration (`/iam`, iam admin OR service account scope `iam:admin`)

**Tenants**: `GET/POST /iam/tenants`, `PATCH /iam/tenants/{id}`.
**Roles**: `GET/POST /iam/roles`, `PATCH /iam/roles/{id}`, `DELETE /iam/roles/{id}` (409 if referenced).
**Profiles**: `GET/POST /iam/profiles`, `GET/PATCH /iam/profiles/{id}`, `GET /iam/profiles/{id}/roles`,
`PUT /iam/profiles/{id}/roles {roles:[names]}` (replaces set; propagation to users on profile).
**Users**: `GET /iam/users`, `POST /iam/users`, `GET /iam/users/{id}`, `PATCH /iam/users/{id}`,
`POST /iam/users/{id}/deactivate`, `POST /iam/users/{id}/activate`, `POST /iam/users/{id}/send-activation`,
`PUT /iam/users/{id}/profile {profile}` (id or slug), `GET /iam/users/{id}/roles`.
**Service accounts**: `GET/POST /iam/service-accounts`, `PATCH /iam/service-accounts/{id}`,
`POST /iam/service-accounts/{id}/rotate-secret`. `client_secret` returned **once** at creation/rotation; stored bcrypt-hashed.
**Lookup**: `GET /iam/users/by-role/{role}` (scope `iam:users:read`), `GET /iam/users/by-aptitude/{aptitude}`
(scope `users:read-by-aptitude`); `?tenant=ir`; active users only. **No assignments returned.**
**Aptitudes**: `GET /iam/aptitudes`. **Health**: `GET /health`.

### `UserBrief`
`{id,email,full_name,tenant_id,kind,status,profile_id,profile_slug,profile_name,roles[],created_at,last_login_at}`

### User status
`pending_activation` | `active` | `disabled`.

### `UserCreate`
`{email,full_name?,tenant?,profile,password?,status=pending_activation|active,send_activation_email=true}` — profile **required** (exactly one).

## Simulated TTT API adapter (`ttt-api`, port 8001)

Actor stand-in for Symfony. **Not** IAM.

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | dark-mode playground |
| GET | `/ttt-api/health` | health |
| GET/PUT | `/ttt-api/config` | `{latency_ms,iam_available,iam_failure_mode,simulated_timeout_ms}` |
| GET | `/ttt-api/permission-map` | TTT permission map |
| POST | `/ttt-api/backoffice/login` | → IAM `/auth/login`; returns hops |
| POST | `/ttt-api/backoffice/refresh` | → IAM `/auth/refresh` |
| POST | `/ttt-api/backoffice/logout` | → IAM `/auth/logout` |
| POST | `/ttt-api/authorize` | `{token,method,endpoint,universe?}` → `{allowed,status,code,steps,exchanges}` |
| * | `/ttt-api/admin/{path}` | passthrough → IAM `/iam/{path}` (forwards Bearer); TTT aptitude-removal guard |
| GET | `/ttt-api/ttt/business-assignments` | TTT-owned assignments |
| GET | `/ttt-api/scenarios` | list 14 scenarios |
| POST | `/ttt-api/scenarios/{name}` | run scenario → `{ok,result,exchanges}` |

### Authorization decision (`/ttt-api/authorize`)
`allowed`, `status` (200/401/403/503), `code` (`allowed`,`invalid_authentication`,`wrong_universe`,
`user_disabled`,`user_unknown`,`insufficient_permissions`,`iam_unavailable`), `steps[]`, `exchanges[]`,
`roles`, `rule`, `required`, `universe`, `kind`.

### Exchange hop shape
`{seq,initiated_by,to,transport,request:{method,url,headers,body},response:{status,body},duration_ms,note,
jwt_validated_by,permission_checked_by,error_handled_by}` — **sanitized**.

## Redaction
`password`, `new_password`, `client_secret`, `secret`, `secret_hash`, `password_hash`, `token`, `access_token`,
`refresh_token`, `authorization`, `api_key`, `x-api-key`, `private_key`, `activation_token`; JWT regex. Same in server logs.

## Email
SMTP → Mailpit. Activation link `{PUBLIC_BASE_URL}/activate?token=…`; reset link `{PUBLIC_BASE_URL}/reset-password?token=…`.
Synthetic only. Mailpit API `http://localhost:8025/api/v1/messages`.
