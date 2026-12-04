# TTT integration preparation (read-only)

## What was inspected

I inspected local repositories **read-only** for an existing TTT Symfony API and a local TTT-430 epic.

**Findings:** no local TTT repository, no TTT Symfony `security.yaml`, no local TTT-430 epic/tickets, no local
Christophe IAM, and no TTT databases were found on this machine. **Nothing was modified.** Therefore the
items below are a **checklist of what to verify**, not findings from a real repo. Do **not** invent
Christophe's contracts; confirm against source.

## Current authentication flow (to verify in real TTT)

Answer with evidence (file:line) when a repo is available:

1. How does TTT Admin frontend obtain a token today? (login endpoint, who calls it)
2. Does TTT API Symfony issue tokens, or does an external IAM? (today vs TTT-430 target: IAM source of truth)
3. Cookie vs `Authorization: Bearer`? CSRF posture?
4. Session vs JWT? Stateless?

## JWT generation & validation (to verify)

1. **Generation**: who signs? alg (RS256/HS256)? key id? iss/aud? TTL? custom claims? `user_function` mapping?
2. **Validation**: Symfony authenticator; which keys/JWKS; iss/aud/exp checks; clock skew; refresh strategy.
3. Real claim names — **do not assume** my sandbox `roles`/`kind`/`profile`. Map explicitly.
4. Real role names/mapping (`ROLE_*` vs TTT aptitudes) — **do not assume**; map explicitly.

## `profile` & `user_function` dependencies (to verify)

1. Current `Profile` entity / table; relation to user; cardinality (TTT-430 wants **exactly one**).
2. Current `user_function` (function/role) source; is it on user vs profile today; any DB `user_function` column?
3. Code referencing `user_function`, `Profile`, role checks; migration path to profile-inherited roles.
4. Whether roles are cached on the token (stale until expiry) vs re-read.

## Symfony authenticators & security config (to verify)

- `config/packages/security.yaml`: firewalls, `stateless`, providers, `access_control`, role hierarchy.
- Authenticators: `Symfony\Component\Security\Http\Authenticator\*`, custom `JWTTokenAuthenticator`,
  `json_login`, remember-me; `Symfony\Bundle\SecurityBundle`.
- `UserProvider` / `PasswordAuthenticatedUserInterface` / `UserInterface::getRoles()`.
- Voters / `@IsGranted` / `security.access_decision`; how endpoint authorization is expressed.
- `lexik/jwt-authentication-bundle`, `lcobucci/jwt`, `web-token/*`, or custom RS256.
- Event listeners on `security.authentication.*`, `kernel.exception` (401/403 shaping).

## Frontend token storage & refresh (to verify)

- Storage: `localStorage` vs `sessionStorage` vs in-memory vs HttpOnly cookie (XSS/CSRF trade-off).
- `Authorization` header injection (HTTP interceptor / `HttpClient` guard); silent refresh; refresh queue;
  retry-once on 401; logout clearing; cross-tab sync; token expiry countdown.
- How 401 vs 403 are surfaced; route guards.
- This sandbox's playground uses in-memory session + explicit refresh for teaching; production choice TBD.

## Connecting the actual Symfony API later (documented path)

The simulated adapter is intentionally thin. Two options:

**Option A — replace the adapter.** Keep `/ttt-api/*` shape from `docs/iam-contract.md`; implement it in
Symfony instead of `ttt-api/app`. Frontend keeps calling `/ttt-api/*`. No IAM changes.

**Option B — frontend → Symfony directly.** Frontend calls real Symfony; Symfony calls IAM. Keep IAM
endpoints; implement Symfony `/auth/login` passthrough, JWKS validation, permission voters, assignment checks.

Minimal contract the Symfony side must satisfy (from `docs/iam-contract.md`):
- call IAM `POST /auth/login`, `/auth/refresh`, `/auth/logout`;
- validate RS256 via IAM `/.well-known/jwks.json`; check iss/aud/exp;
- re-check live user + roles in IAM (or accept JWT roles until expiry — pick consciously);
- implement endpoint authorization in Symfony (voters), keep business assignments in TTT;
- service-account token `POST /auth/service-accounts/token`; user lookup `GET /iam/users/by-aptitude/{a}`;
- block aptitude removal when TTT business assignments reference it (scenario 14);
- never put business-application accounts into IAM.

## Potential integration points for TTT-431 … TTT-446 (16 tickets, unverified)

Exact ticket scope is **not available locally**; do not invent. Likely touch points to confirm:

| Ticket (unverified title) | Candidate integration point in sandbox / real TTT |
|---|---|
| TTT-431 | IAM source-of-truth wiring; replace local login with IAM `/auth/login` |
| TTT-432 | JWT validation authenticator; JWKS; claim mapping |
| TTT-433 | Refresh token rotation + logout revocation |
| TTT-434 | Profile model; **exactly one profile per user** |
| TTT-435 | Role inheritance from profile; remove direct user→role |
| TTT-436 | `user_function` → aptitude migration |
| TTT-437 | expert aptitude |
| TTT-438 | appointment handler aptitude |
| TTT-439 | conversation manager aptitude |
| TTT-440 | pilot aptitude |
| TTT-441 | perimeter administrator aptitude |
| TTT-442 | Service-account auth + scopes |
| TTT-443 | Users by aptitude lookup API for TTT |
| TTT-444 | Endpoint authorization mapping (TTT voters) |
| TTT-445 | Business assignments remain in TTT; aptitude-removal guard |
| TTT-446 | Business app accounts kept outside IAM |

*(IDs TTT-431…TTT-446 are the 16 tickets implied by "Gestion des rôles Backoffice"; **titles unverified**.)*

## Read-only guarantee

No existing TTT repository, `.env`, database, or migration was modified. This sandbox is an independent
project (`iam-sandbox`) and never writes outside itself.
