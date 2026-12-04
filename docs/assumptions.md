# Assumptions

## A. Confirmed epic requirements (given in the task for TTT-430)

Not assumptions — explicitly required. See `docs/epic-mapping.md`:

1. Dedicated **IR tenant**.
2. **IAM users, profiles, roles, service accounts.**
3. **Each Backoffice user has exactly one IAM profile.**
4. **Roles inherited from profiles, not assigned directly to users.**
5. **IAM is source of truth for Backoffice identities and roles.**
6. **Business application accounts remain outside IAM.**
7. **Aptitudes:** expert, appointment handler, conversation manager, pilot, perimeter administrator.
8. **Authorized service accounts can retrieve users by aptitude.**
9. **Business assignments + endpoint authorization in TTT, not IAM.**

## B. TTT-430 epic + 16 tickets availability

- **No local TTT-430 epic or ticket files were found.** Searched for `TTT-430`, `Gestion des rôles
  Backoffice`, ticket exports, and local TTT repos. **Nothing was modified.** Confirmed requirements above
  come from the task text only. Ticket **titles/contents are unverified**; IDs **TTT-431…TTT-446** are inferred
  from the task's reference to "TTT-431 through TTT-446" (16 tickets), not read from source.
- The task uses **English** aptitude names. Real TTT may use French labels / different slugs. **We do not
  invent Christophe's mapping.** Our slugs (`expert`, `appointment_handler`, `conversation_manager`, `pilot`,
  `perimeter_administrator`) are explicitly sandbox values, configurable. **Unverified.**

## C. No real Christophe IAM contract

- **No local production IAM by Christophe was found.** Nothing below claims its real API.
- **Endpoint paths, HTTP shapes, JWT claims, role names, service-account scopes, error codes** in
  `docs/iam-contract.md` are **MY simulated contract**, chosen to be clean and standard, and **must be
  re-verified** against the real IAM. Real `user_function` / `Profile` / Symfony dependencies are **unknown**.
- Claim `roles`, `kind`, `profile`, `tid`, `scope`, `client_id` are **sandbox inventions**, not assertions
  about Christophe's JWT. `kid`, `iss`, `aud`, `exp`, `iat`, `nbf`, `sub`, `jti` are standard JWT registered claims.

## D. No local TTT Symfony repository

- **No existing TTT Symfony repo was available** to inspect read-only. Therefore sections in
  `docs/ttt-integration.md` describe **what to inspect** and **where hooks go**, not what was found.
- **Current TTT auth flow, JWT generation/validation, `user_function`, Symfony authenticators/security
  config, frontend token storage/refresh, real endpoint authorization** are **unverified** in the real TTT.
- The **simulated TTT API adapter** (`ttt-api/`) is explicitly a stand-in. Path to real Symfony documented.

## E. Explicit assumptions made in the sandbox (verify later)

| Topic | Assumption | Why | Configurable? |
|---|---|---|---|
| JWT format | RS256, `kid`, iss/aud/exp/iat/nbf | standard, real signing | iss/aud/key/kid env |
| Access TTL | 900s default | task says 15 min | env + `PUT /auth/config` |
| Refresh TTL | 86400s default | not specified | env + `PUT /auth/config` |
| Refresh tokens | opaque, hashed, rotation, revoke | security best practice; "rotation" required | ttl env |
| Reset/activation TTL | 3600 / 172800s | not specified | env |
| Password policy | min length 8 | not specified | code |
| Password hashing | bcrypt (cost 12) | "hash passwords" | code |
| Tenant field | `tenant` slug `ir` | "dedicated IR tenant" | env + admin API |
| `kind` | `backoffice` / `service_account` users vs business outside IAM | TTT-430 #6 | code |
| Profile `slug` + `name` | profile has id+slug | not specified | admin API |
| Role `name` slug | stable machine name | needed for mapping | admin API |
| Service-account scopes | `iam:users:read`, `users:read-by-aptitude`, `iam:admin`, ... | "authorized service accounts" | admin API |
| Admin guard | `iam_admin` OR `perimeter_administrator` OR SA `iam:admin` | perimeter administrator aptitude | code |
| TTT permission map | sample rules in `PERMISSION_MAP` | TTT owns endpoint auth; contents are **examples** | code |
| TTT universe | `backoffice` vs `application` | scenario "Backoffice ... application universe" | code |
| TTT aptitude-removal guard | 409 if TTT assignments reference aptitude | TTT-430 #9 | code + seeded assignments |
| Disabled-user handling | JWT valid till exp BUT TTT live-checks IAM; refresh fails | "disabled IAM user" scenario | code |
| Propagation timing | live re-read in TTT + new roles on refresh; old JWT snapshot till exp | consistent with JWT | code |
| Email | Mailpit; no external delivery; single-use links | "Mailpit" required | SMTP env + `PUBLIC_BASE_URL` |
| Sanitization | redact creds/tokens; log redaction | "redact credentials and tokens from logs" | code |
| Synthetic data | `@ir.example`, `*@example.test`, obvious dev secrets | "synthetic accounts only" | env |

## F. Not asserted (unknown until verified with real TTT/IAM)

- Real Christophe IAM paths/shapes/claims; real `user_function` semantics; real `Profile` model; real role names.
- Real Symfony `security.yaml`, authenticators, `JWTTokenAuthenticator`, `UserProvider`, role hierarchy, voters.
- Real frontend token storage (localStorage vs memory vs HttpOnly cookie) and refresh UX.
- Real TTT-431…TTT-446 scope.
- Whether production IAM issues its own refresh tokens or relies on something else.
- Real production tenant naming for "IR" (we only know a **dedicated IR tenant** is required).

## G. Fidelity notes (simulation, honest)

- "TTT API Symfony" is **simulated in FastAPI**, not Symfony. JWT validation + permission checks are **real**
  against real IAM-issued RS256 tokens; only the framework differs.
- "IAM unavailable" / latency / `error_500` are **injected flags**, plus real connection handling.
- Scenario exchanges record **real HTTP** to IAM; synthetic FE↔TTT hops are labelled. Nothing is a static mock.
- SQLite + single worker for simplicity; not a production HA design.
