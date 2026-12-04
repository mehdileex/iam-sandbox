# Epic mapping — TTT-430 "Gestion des rôles Backoffice"

## Availability of the epic + 16 tickets

**No local copy was found.** I searched the workspace for `TTT-430`, `Gestion des rôles Backoffice`, TTT
repositories, and a local Christophe IAM. Nothing matching was present, and **no existing TTT repository or
database was modified** (read-only inspection attempted; nothing to inspect). Therefore:

- The **business rules implemented here are exactly those stated in the task** (see below).
- The task states the epic has **16 tickets** and references **"Potential integration points for TTT-431
  through TTT-446"**. That implies ticket IDs **TTT-431 … TTT-446**, but **ticket titles/contents are not
  available locally and are not invented**. Mapping below is at **epic level**; per-ticket mapping is marked
  *unverified* and should be completed against the real tickets.

## Confirmed requirements (from TTT-430 as given in the task)

These are treated as **confirmed epic requirements**:

1. A **dedicated IR tenant**.
2. **IAM users, profiles, roles, service accounts.**
3. **Each Backoffice user has exactly one IAM profile.**
4. **Roles are inherited from profiles, not assigned directly to users.**
5. **IAM is the source of truth for Backoffice identities and roles.**
6. **Business application accounts remain outside IAM.**
7. **Aptitude roles:** expert, appointment handler, conversation manager, pilot, perimeter administrator.
8. **Authorized service accounts can retrieve users by aptitude.**
9. **Business assignments and endpoint authorization decisions stay in TTT, not IAM.**

## Feature → epic mapping

| Implemented feature | Where | TTT-430 requirement | Ticket(s) |
|---|---|---|---|
| Dedicated IR tenant `ir`; multi-tenant | `tenants`, `Tenant` | #1 | epic; per-ticket **unverified** |
| IAM users (Backoffice) | `users`, `/iam/users*` | #2 | epic; **unverified** |
| Profiles | `profiles`, `profile_roles` | #2 | epic; **unverified** |
| Roles | `roles` | #2 | epic; **unverified** |
| Service accounts | `service_accounts`, `/auth/service-accounts/token` | #2 | epic; **unverified** |
| Exactly one profile per user (`profile_id NOT NULL`) | schema + API | #3 | epic; **unverified** |
| Roles inherited from profile only (no user→role) | schema + `User.roles` | #4 | epic; **unverified** |
| IAM source of truth; TTT reads live | `/iam/*`, TTT re-check | #5 | epic; **unverified** |
| Business app accounts outside IAM | not modelled in IAM; universe check | #6 | epic; **unverified** |
| Aptitude: expert | `roles.expert`, profile | #7 | epic; **unverified** |
| Aptitude: appointment_handler ("appointment handler") | `roles.appointment_handler` | #7 | epic; **unverified** |
| Aptitude: conversation_manager ("conversation manager") | `roles.conversation_manager` | #7 | epic; **unverified** |
| Aptitude: pilot | `roles.pilot` | #7 | epic; **unverified** |
| Aptitude: perimeter_administrator ("perimeter administrator") | `roles.perimeter_administrator` | #7 | epic; **unverified** |
| Service account retrieves users by aptitude | `GET /iam/users/by-aptitude/{a}`, scope `users:read-by-aptitude` | #8 | epic; **unverified** |
| Service account retrieves users by role | `GET /iam/users/by-role/{r}`, scope `iam:users:read` | #8 | epic; **unverified** |
| Business assignments in TTT | `BUSINESS_ASSIGNMENTS` (TTT store) | #9 | epic; **unverified** |
| Endpoint authorization in TTT | `PERMISSION_MAP`, `/ttt-api/authorize` | #9 | epic; **unverified** |
| Aptitude removal blocked if TTT assignments reference it | `/ttt-api/admin/profiles/*/roles` guard; scenario 14 | #9 | epic; **unverified** |

## Authentication lifecycle mapping (task-required)

| Flow | Endpoint | Notes |
|---|---|---|
| Login email+password | `POST /auth/login` | 401 invalid; 403 disabled/not-activated |
| Access token w/ roles | RS256 JWT | claims in `docs/iam-contract.md` |
| Refresh rotation | `POST /auth/refresh` | old revoked; reuse rejected |
| Logout + revocation | `POST /auth/logout`, `/auth/logout-all` | |
| JWKS / public key | `GET /.well-known/jwks.json`, `/auth/jwks`, `/auth/public-key` | |
| Forgot password | `POST /auth/forgot-password` | Mailpit; no existence leak |
| Password reset | `POST /auth/reset-password` | single-use; sessions revoked |
| First connection / activation | `POST /iam/users` + `POST /auth/activate` (`/auth/first-connection`) | |
| User create/update/deactivate | `/iam/users*` | |
| Profile assignment | `PUT /iam/users/{id}/profile` | |
| Role retrieval | `GET /auth/me`, `/iam/users/{id}/roles`, `/iam/profiles/{id}/roles` | |
| Service account auth | `POST /auth/service-accounts/token` | |
| Access token TTL | `ACCESS_TOKEN_TTL_SECONDS`=900 + `PUT /auth/config` | default 15 min |

## Integration points for TTT-431 … TTT-446 (unverified)

The task says *"Potential integration points for TTT-431 through TTT-446."* Without ticket contents, these
are **suggested hooks**, not claims about actual ticket scope. See `docs/ttt-integration.md`.

| Suggested area | Sandbox hook |
|---|---|
| TTT-431 … TTT-446 (16 tickets, contents unverified) | `docs/ttt-integration.md` checklist + `/ttt-api/*` adapter contract |

## Scenario → requirement coverage

14 scenarios map to task §5. See README + `docs/sequences.md`. All are executed by integration tests
(`tests/integration/test_ttt_api.py`).
