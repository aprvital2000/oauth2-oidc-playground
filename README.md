# OAuth 2.0 / OIDC Playground

A fully local, **zero-dependency** implementation of OAuth 2.0 and OpenID Connect
with the Authorization Server and Identity Provider as **separate modules**.

**Requirements:** Node.js 16+  ·  No `npm install` needed.

---

## Quick Start

```bash
# Option A — run everything + automated tests (recommended first run)
node start-all.js --test

# Option B — start all servers, then open browser
node start-all.js
# → open http://localhost:3003

# Option C — start each server individually in separate terminals
node idp-server.js       # terminal 1 — Identity Provider  :3004
node auth-server.js      # terminal 2 — Authorization Server :3001
node resource-server.js  # terminal 3 — Resource Server     :3002
node client.js           # terminal 4 — Client App          :3003
node test-all.js         # terminal 5 — after servers are up
```

---

## Architecture

```
┌───────────────────────────────────────────────────────────────┐
│                     Browser / Test Runner                     │
└────────────┬─────────────────────┬────────────────────────────┘
             │                     │
             ▼                     ▼
┌────────────────────┐   ┌───────────────────────────┐
│  Client App :3003  │   │  Resource Server   :3002  │
│  (Relying Party)   │   │  GET /api/profile         │
│  PKCE + OIDC flow  │   │  GET /api/admin           │
│  /start-auth       │   │  Validates RS256 JWT      │
│  /callback         │   │  Scope enforcement        │
└─────────┬──────────┘   └──────────┬────────────────┘
          │ redirects               │ fetches JWKS on boot
          │                         │
          ▼                         ▼
┌──────────────────────────────────────────────────────┐
│           Authorization Server (AS) :3001            │
│                                                      │
│  /.well-known/openid-configuration   (OIDC discovery)│
│  /.well-known/jwks.json              (AS public key) │
│  GET  /authorize    → delegates auth to IdP          │
│  GET  /idp-callback ← receives signed auth assertion │
│  POST /token        (authorization_code, client_creds│
│                      refresh_token)                  │
│  GET  /userinfo     (claims from cached IdP data)    │
│  POST /introspect   (RFC 7662)                       │
│  POST /revoke       (RFC 7009)                       │
│                                                      │
│  Owns: client registry, auth codes, tokens, scopes   │
│  Does NOT own: passwords, user store, SSO sessions   │
└───────────────────────┬──────────────────────────────┘
                        │  browser redirect + JWT assertion
                        ▼
┌──────────────────────────────────────────────────────┐
│           Identity Provider (IdP) :3004              │
│                                                      │
│  /.well-known/jwks.json   (IdP public key)           │
│  GET  /authenticate       (login form or SSO path)   │
│  POST /authenticate       (credential validation)    │
│  GET  /logout             (clear SSO session)        │
│  GET  /health                                        │
│                                                      │
│  Owns: user store, passwords, SSO session cookies    │
│  Issues: signed auth_assertion JWTs (2-min TTL)      │
│  Never sees: OAuth clients, scopes, access tokens    │
└──────────────────────────────────────────────────────┘
```

### AS ↔ IdP Protocol (the key separation)

```
Browser           AS :3001                   IdP :3004
   │                  │                           │
   │─GET /authorize──▶│                           │
   │                  │─redirect to IdP──────────▶│
   │◀─────────────────────302─────────────────────│
   │─GET /authenticate (+ SSO cookie if any)─────▶│
   │                  │         [validates creds / SSO]
   │◀──302 to AS /idp-callback?auth_assertion=JWT─│
   │─GET /idp-callback?auth_assertion=<jwt>──────▶│
   │                  │ [verifies JWT sig via IdP JWKS]
   │◀────302 to client /callback?code=<code>──────│
   │─POST /token (code + PKCE verifier)──────────▶│
   │◀─{ access_token, id_token, refresh_token }───│
```

The `auth_assertion` is a **short-lived RS256 JWT** (2-minute TTL) signed by the IdP's private key, addressed to the AS (`aud = http://localhost:3001`). The AS verifies it using the IdP's JWKS. Passwords never leave the IdP.

---

## Files

| File | Role | Port |
|---|---|---|
| `idp-server.js` | Identity Provider — user store, login form, SSO sessions, auth assertions | 3004 |
| `auth-server.js` | Authorization Server — OAuth2/OIDC flows, token issuance, client registry | 3001 |
| `resource-server.js` | Protected API — JWT validation, scope enforcement | 3002 |
| `client.js` | Relying Party / browser client with login UI | 3003 |
| `test-all.js` | End-to-end automated test suite (10 flows) | — |
| `crypto-utils.js` | Shared: RS256 JWT, PKCE S256, base64url, JWK export | — |
| `start-all.js` | Process orchestrator | — |

---

## Registered Clients (AS)

| client_id | Type | Auth method | Grant types |
|---|---|---|---|
| `spa-client` | Public (SPA/native) | PKCE S256 (no secret) | authorization_code, refresh_token |
| `server-client` | Confidential | `client_secret = server-secret-abc123` | authorization_code, refresh_token |
| `m2m-client` | Confidential | `client_secret = m2m-secret-xyz789` | client_credentials |

## Test Users (IdP)

| Username | Password | sub | Roles |
|---|---|---|---|
| alice | alice123 | user-001 | user, admin |
| bob | bob456 | user-002 | user |

---

## Flows Covered

### 1. Authorization Code + PKCE (OIDC)
`spa-client` uses S256 code challenge. Produces `access_token + id_token + refresh_token`.
ID Token includes: `sub`, `iss`, `aud`, `exp`, `iat`, `nonce`, `at_hash`, `email`, `name`.

### 2. Client Credentials (M2M)
`m2m-client` authenticates with `client_secret`. No user, no `id_token`. Gets `admin` scope.

### 3. Refresh Token Rotation
Each `/token` refresh call issues a **new** refresh token and invalidates the old one.
Replaying the old token → `400 invalid_grant` + entire token family is revoked.

### 4. Token Revocation — RFC 7009
`POST /revoke` accepts access tokens (tracked by JTI) or refresh tokens.
Introspection reflects the revoked state immediately.

### 5. Token Introspection — RFC 7662
`POST /introspect` returns `{ active: true, ...claims }` or `{ active: false }`.
Protected with client authentication.

### 6. SSO Session
Login at the IdP sets an `HttpOnly` `idp_session` cookie on the IdP domain.  
A second client redirecting to `/authorize` triggers the IdP SSO fast-path — no re-authentication.

### 7. Scope Enforcement at Resource Server
- `GET /api/public` — no auth
- `GET /api/profile` — requires `read:data`
- `POST /api/data` — requires `write:data`
- `GET /api/admin` — requires `admin` (only `m2m-client` has this)

---

## Security Properties Demonstrated

| Property | Implementation |
|---|---|
| PKCE S256 prevents code interception | `verifyPKCE()` in `crypto-utils.js` |
| Auth codes are single-use | `AUTH_CODES.delete(code)` after first exchange |
| Nonce prevents ID Token replay | Nonce embedded in ID Token; client verifies match |
| `at_hash` ties ID Token to access token | `computeAtHash()` in `crypto-utils.js` |
| Refresh token rotation limits theft window | New RT issued, old invalidated on every use |
| Token family revocation on theft detection | Client mismatch on refresh → revoke entire family |
| JTI-based access token revocation | `REVOKED_JTIS` set checked at `/introspect` |
| Audience validation at Resource Server | `aud !== 'http://localhost:3002'` → 401 |
| Scope enforcement at Resource Server | `requireAuth(req, res, ['scope'])` middleware |
| AS verifies IdP assertions cryptographically | RS256 verify against IdP JWKS |
| Auth assertions are audience-restricted | `aud = http://localhost:3001` check in AS |
| Auth assertions expire in 2 minutes | `exp = now + 120` — single round-trip window |
| Passwords never leave the IdP | AS only receives signed assertions, never credentials |

---

## Known Simplifications (Production Gaps)

| Gap | Production fix |
|---|---|
| All state in-memory | Persistent store (Redis, Postgres) |
| No TLS | HTTPS + `Secure` cookie flags everywhere |
| RS validates JWT locally only | RS calls `/introspect` on each request, or uses short-lived tokens + revocation webhooks |
| No consent screen | Show scope approval UI; persist user consent decisions |
| No back-channel SLO | AS pushes `POST /logout` to all active RPs on session end (RFC 9178) |
| Static RSA keys | Key rotation with JWKS `kid` versioning |
| Auth assertion replay detection | AS checks assertion `jti` against a short-lived nonce store |
| No rate limiting | Add per-client and per-IP rate limits on `/token` and `/authenticate` |
