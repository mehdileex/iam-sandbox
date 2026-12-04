# Sequence diagrams (Mermaid)

Actors: **FE** = TTT Admin frontend · **TTT** = TTT API Symfony (simulated) · **IAM** = IAM Python · **Mail** = Mailpit.
JWT validation in TTT uses IAM's public key (JWKS). IAM never checks application permissions.

## 0. JWKS key retrieval

```mermaid
sequenceDiagram
    participant TTT
    participant IAM
    TTT->>IAM: GET /.well-known/jwks.json
    IAM-->>TTT: {keys:[{kty:RSA, alg:RS256, kid, n, e}]}
    Note over TTT: cache key by kid; verify RS256 locally
```

## 1. Successful Backoffice login

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: POST /ttt-api/backoffice/login {email,password,tenant=ir}
    TTT->>IAM: POST /auth/login {email,password,tenant}
    IAM->>IAM: find user (IR tenant); verify bcrypt; require status=active
    IAM->>IAM: load single profile; roles=inherited
    IAM->>IAM: sign RS256 JWT (kid); mint opaque refresh (store SHA-256)
    IAM-->>TTT: 200 {access_token,refresh_token,expires_in,user}
    TTT-->>FE: 200 + sanitized exchange hops
    Note over FE: JWT decoder + expiration countdown
```

## 2. Invalid credentials

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: POST /ttt-api/backoffice/login
    TTT->>IAM: POST /auth/login
    IAM->>IAM: user unknown OR bcrypt verify fails (no reveal)
    IAM-->>TTT: 401 invalid credentials
    TTT-->>FE: 401 (no token issued)
```

## 3. Access token verification (every protected call)

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: GET /ttt/api/... (Authorization: Bearer JWT)
    TTT->>IAM: GET /.well-known/jwks.json (cached)
    TTT->>TTT: verify RS256 + kid + iss + aud + exp  [JWT validated by TTT]
    TTT->>IAM: GET /iam/users/{sub} (service account token)
    IAM-->>TTT: user + live roles + status
    TTT->>TTT: require status=active; match permission map; universe check [permission checked by TTT]
    TTT-->>FE: 200 / 401 / 403 / 503
```

## 4. Expired access token → refresh

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: protected call with expired JWT
    TTT-->>FE: 401 (exp)
    FE->>TTT: POST /ttt-api/backoffice/refresh {refresh_token}
    TTT->>IAM: POST /auth/refresh {refresh_token}
    IAM->>IAM: token exists, not revoked, not expired; user active
    IAM->>IAM: revoke old; mint NEW refresh (rotation); sign NEW JWT
    IAM-->>TTT: 200 {access_token,refresh_token,...}
    TTT-->>FE: 200
    FE->>TTT: retry protected call with new JWT
    TTT-->>FE: 200
```

## 5. Invalid / revoked refresh token

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: POST /ttt-api/backoffice/refresh {refresh_token}
    TTT->>IAM: POST /auth/refresh
    alt unknown token
        IAM-->>TTT: 401 invalid refresh token
    else revoked (logout / rotated / reuse / reset / disabled)
        IAM-->>TTT: 401 revoked
    else expired
        IAM-->>TTT: 401 expired
    end
    TTT-->>FE: 401 -> re-authenticate
```

## 6. Logout + revocation

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: POST /ttt-api/backoffice/logout {refresh_token}
    TTT->>IAM: POST /auth/logout {refresh_token}
    IAM->>IAM: mark refresh token revoked_at
    IAM-->>TTT: 200 revoked
    TTT-->>FE: 200
    Note over FE: drop access + refresh locally
    opt logout everywhere
        FE->>IAM: POST /auth/logout-all (Bearer)
        IAM->>IAM: revoke all user refresh tokens
    end
```

## 7. Forgot password

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    participant Mail
    FE->>IAM: POST /auth/forgot-password {email,tenant}
    IAM->>IAM: if user exists & not disabled: create single-use reset token (hashed, expiring)
    IAM->>Mail: SMTP email with reset link ?token=...
    IAM-->>FE: 200 (always; never reveals existence)
    Mail-->>FE: (synthetic email visible in Mailpit UI)
```

## 8. Password reset

```mermaid
sequenceDiagram
    participant FE
    participant IAM
    FE->>IAM: POST /auth/reset-password {token,new_password}
    IAM->>IAM: token known + unused + unexpired
    IAM->>IAM: password=bcrypt(new); mark token used; REVOKE all refresh tokens
    IAM-->>FE: 200
    FE->>IAM: POST /auth/login with new password
    IAM-->>FE: 200 tokens
```

## 9. First connection / account activation

```mermaid
sequenceDiagram
    participant Admin
    participant IAM
    participant Mail
    participant FE
    Admin->>IAM: POST /iam/users {status=pending_activation,...} (iam admin)
    IAM->>IAM: create user, no usable password, profile assigned
    IAM->>Mail: SMTP activation email ?token=...
    FE->>IAM: POST /auth/activate {token,password,full_name}
    IAM->>IAM: token known+unused+unexpired; set bcrypt password; status=active; mark used
    IAM-->>FE: 200
    FE->>IAM: POST /auth/login
    IAM-->>FE: 200 tokens
```

## 10. User creation

```mermaid
sequenceDiagram
    participant Admin
    participant IAM
    Admin->>IAM: POST /iam/users {email,profile,...} (iam admin / SA iam:admin)
    IAM->>IAM: require exactly one valid profile in tenant; unique email; optional bcrypt password
    alt pending_activation
        IAM->>IAM: send activation email (Mailpit)
    end
    IAM-->>Admin: 201 UserBrief (no secrets)
```

## 11. User update

```mermaid
sequenceDiagram
    participant Admin
    participant IAM
    Admin->>IAM: PATCH /iam/users/{id} {full_name,email,password}
    IAM->>IAM: update; re-hash password if provided; unique email
    IAM-->>Admin: 200 UserBrief
```

## 12. User deactivation (disabled IAM user)

```mermaid
sequenceDiagram
    participant Admin
    participant IAM
    participant TTT
    participant FE
    Admin->>IAM: POST /iam/users/{id}/deactivate
    IAM->>IAM: status=disabled
    Note over FE: existing JWT still cryptographically valid until exp BUT...
    FE->>TTT: protected call with still-unexpired JWT
    TTT->>IAM: live user check
    IAM-->>TTT: status=disabled
    TTT-->>FE: 401/403
    FE->>TTT: POST refresh
    TTT->>IAM: POST /auth/refresh
    IAM-->>TTT: 403 user not active
    TTT-->>FE: 401
    FE->>IAM: POST /auth/login
    IAM-->>FE: 403 user_disabled
```

## 13. Profile assignment + role propagation

```mermaid
sequenceDiagram
    participant Admin
    participant IAM
    participant TTT
    participant FE
    Admin->>IAM: PUT /iam/users/{id}/profile {profile}
    IAM->>IAM: user.profile_id=...; roles recomputed from profile
    Note over IAM: no user→role table; roles only on profiles
    Admin->>IAM: PUT /iam/profiles/{id}/roles {roles}
    IAM->>IAM: replace profile role set
    Note over FE: current JWT unchanged until expiry (claims snapshot)
    FE->>TTT: protected call
    TTT->>IAM: live user + roles
    TTT-->>FE: decision uses LIVE roles
    FE->>TTT: POST /ttt-api/backoffice/refresh
    IAM-->>FE: NEW JWT with updated roles
```

## 14. Role retrieval

```mermaid
sequenceDiagram
    participant FE
    participant IAM
    FE->>IAM: GET /auth/me (Bearer)
    IAM-->>FE: UserBrief {profile_slug, roles[]}
    FE->>IAM: GET /iam/users/{id}/roles
    IAM-->>FE: roles inherited from profile
```

## 15. Service account authentication

```mermaid
sequenceDiagram
    participant SA as Service account (e.g. ttt-api)
    participant IAM
    SA->>IAM: POST /auth/service-accounts/token {client_id,client_secret}
    IAM->>IAM: find SA; verify bcrypt secret; require active
    IAM->>IAM: sign RS256 JWT kind=service_account; scope=scopes
    IAM-->>SA: 200 {access_token,expires_in,scope}
    SA->>IAM: call scoped endpoint (Bearer)
```

## 16. User lookup by role / aptitude (service account)

```mermaid
sequenceDiagram
    participant TTT as TTT API (service account)
    participant IAM
    TTT->>IAM: POST /auth/service-accounts/token
    IAM-->>TTT: token (scope incl. users:read-by-aptitude / iam:users:read)
    TTT->>IAM: GET /iam/users/by-aptitude/{aptitude}?tenant=ir
    IAM->>IAM: require scope; filter active users whose profile roles contain aptitude
    IAM-->>TTT: 200 [UserBrief...] (no assignments; TTT keeps those)
    Note over TTT: TTT decides endpoint auth + business assignments; IAM just returns identities+roles
```

## 17. Insufficient permissions (403)

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    FE->>TTT: protected call with VALID JWT but missing role
    TTT->>TTT: JWT ok; user active; permission map requires role X
    TTT-->>FE: 403 insufficient_permissions [handled by TTT]
```

## 18. Invalid authentication (401)

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    FE->>TTT: protected call (no token | garbage | bad sig | expired | wrong aud/iss)
    TTT->>TTT: JWT verification fails
    TTT-->>FE: 401 invalid_authentication [handled by TTT]
```

## 19. Backoffice account attempting the application universe

```mermaid
sequenceDiagram
    participant FE as Backoffice user
    participant TTT
    FE->>TTT: GET /app/api/... (application universe) with Backoffice JWT
    TTT->>TTT: kind=backoffice_user; universe=application
    Note over TTT: Backoffice identity != business account; business accounts live OUTSIDE IAM
    TTT-->>FE: 403 wrong_universe
```

## 20. Aptitude removal still referenced by TTT business assignments

```mermaid
sequenceDiagram
    participant Admin
    participant TTT
    participant IAM
    Admin->>TTT: PUT /ttt-api/admin/profiles/{id}/roles (remove aptitude X)
    TTT->>IAM: GET current profile roles
    TTT->>TTT: check own business-assignment store for references to X
    alt assignments reference X
        TTT-->>Admin: 409 aptitude still referenced by TTT business assignments
        Note over IAM: IAM NOT called; IAM does not know business assignments
    else no references
        TTT->>IAM: PUT /iam/profiles/{id}/roles
        IAM-->>TTT: 200
    end
```

## 21. IAM unavailable

```mermaid
sequenceDiagram
    participant FE
    participant TTT
    participant IAM
    FE->>TTT: POST /ttt-api/backoffice/login
    TTT-xIAM: POST /auth/login (connection error / simulated outage)
    TTT-->>FE: 503 IAM unavailable
    Note over TTT: no token issued; TTT fails closed for live checks
    Note over FE: already-issued JWTs remain cryptographically valid until exp,<br/>but TTT live-checks against IAM fail closed
```

## 22. Password reset simulation (playground)

```mermaid
sequenceDiagram
    participant FE
    participant IAM
    participant Mail
    FE->>IAM: POST /auth/forgot-password
    IAM->>Mail: reset email
    FE->>Mail: read synthetic email (Mailpit UI/API)
    FE->>IAM: POST /auth/reset-password {token,new_password}
    IAM-->>FE: 200
```
