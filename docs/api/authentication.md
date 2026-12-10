# Authentication

This guide documents the committed behavior of the Plexichat `/auth` HTTP
routes (`src/api/routes/auth/`): registration, login and two-factor
authentication (2FA), sessions and revocation, password recovery, OAuth/OIDC
sign-in, and passkeys. For operator configuration, see
[Authentication configuration](../deployment/configuration/config-authentication.md).

## Conventions

**Base URL**: `https://api.plexichat.com/api/v1` in production,
`http://localhost:8000/api/v1` for local development. The prefix comes from
`api.api_prefix` (default `/api/v1`, `src/config_defaults.py`); every path
below is relative to `/api/v1`.

**Response envelopes**

* `LoginResponse` is returned by registration, login, 2FA completion, OAuth
  callback, passkey authentication, and refresh. On success it carries
  `status`, `user`, `expires_in` (session lifetime in seconds), and `token`
  (see credential modes below); when a 2FA challenge is required it carries
  `status: "two_factor_required"`, `challenge_token`, `methods`, and
  `expires_in` (the challenge TTL, 300 seconds). The status values are the
  `AuthStatus` enum values in `src/core/auth/models.py`.
* Simple mutations return `{"success": true, "message": null}`
  (`SuccessResponse`, `src/api/schemas/common.py`). `revoke-all` adds
  `revoked_count`.
* Errors return FastAPI's standard wrapper around the route's error payload:
  `{"detail": {"error": {"code": 400, "message": "..."}}}`
  (`ErrorResponse`, `src/api/schemas/common.py`).

**Credential modes** (`src/api/routes/auth/cookies.py`,
`src/api/schemas/auth.py`)

* **Browser (default)**: a successful auth response sets
  `Set-Cookie: __Host-plexichat_token=<token>; HttpOnly; Secure; SameSite=Lax; Path=/`
  and the JSON body has `token: null`. The `Secure` flag is on by default and
  is controlled by `authentication.security.session_cookie_secure`; when an
  operator disables it for plain-HTTP development the cookie keeps the legacy
  name `plexichat_token` (browsers reject `__Host-` cookies that are not
  `Secure`). Both names are read and cleared, so existing sessions survive the
  switch. The `__Host-` prefix makes the browser reject any cookie for this
  name that carries a `Domain` attribute, closing cookie-tossing/session
  fixation from sibling subdomains. The cookie is the credential; JavaScript
  never receives the raw token.
* **Non-browser clients** that cannot persist cookies (CLI, bots, self-test)
  opt in with `X-Plexichat-Token-Mode: bearer` to receive the raw session
  token in the JSON `token` field. Any other or missing header means cookie
  mode.
* **Cookie CSRF**: state-changing requests authenticated by the cookie must
  also send `X-Plexichat-Request: 1` and an `Origin`/`Referer` matching the
  CORS allow-list. `Sec-Fetch-Site: cross-site` is always rejected with `403`.
  Bearer-authenticated requests are unaffected. See
  `src/api/middleware/authentication.py`.

## Token types

The middleware parses exactly two `Authorization` schemes
(`src/api/middleware/authentication.py`, `src/core/auth/models.py`):

| Credential | Header | Notes |
|---|---|---|
| User session | `Authorization: Bearer <token>` | Minted by login, registration, 2FA completion, OAuth callback, passkey authentication, and refresh. Carries a `session_id`. |
| Bot token | `Authorization: Bot <token>` | Bot application token. Its `user_id` is the human owner. |
| Session cookie | `__Host-plexichat_token` (legacy `plexichat_token` when `Secure` is disabled) | The browser's HttpOnly equivalent of a Bearer session. |
| Gateway ticket | `token` in the WebSocket `IDENTIFY` | Short-lived `wst.*` ticket from `POST /auth/ws-ticket`. |

Token values match `[A-Za-z0-9._-]+`. OAuth application tokens and admin
access tokens are managed outside `/auth`; see
[OAuth scopes](../oauth-scopes.md) and the
[Admin API](admin.md).

## Register an account

### POST /auth/register

| Field | Type | Required | Description |
|---|---|---|---|
| `username` | string | Yes | 3–32 characters, unique |
| `email` | string | Yes | Valid email address |
| `password` | string | Yes | Checked against the server password policy |
| `age` | integer | No | Required when the age gate is enabled in boolean mode |
| `age_verified` | boolean | No | Not an age attestation; ignored as proof by the server |
| `dob` | string | No | `YYYY-MM-DD`, required when the age gate uses date-of-birth mode |

Registration creates the account, applies new-user features, and immediately
creates a session (auto-login) — it never returns a 2FA challenge. The
response is a successful `LoginResponse` with an HttpOnly cookie. `age_verified`
is caller-supplied and the route deliberately fails closed when the age gate
is enabled (`src/api/routes/auth/register.py`).

```bash
curl -i -X POST http://localhost:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -H 'X-Plexichat-Token-Mode: bearer' \
  -d '{"username":"alice","email":"alice@example.com","password":"SecurePass123!"}'
```

| Status | Meaning |
|---|---|
| `200` | Account created; `LoginResponse` with a session |
| `400` | Invalid username/email, weak password, or age-gate rejection |
| `401` | Auto-login failed after registration |
| `409` | Username or email already exists |
| `500` | Auth module unavailable / internal error |

Query `GET /auth/password-requirements` for the active password policy.

## Log in

### POST /auth/login

| Field | Type | Required | Description |
|---|---|---|---|
| `username` | string | Yes | Username or email (up to 254 characters) |
| `password` | string | Yes | Account password |
| `device_fingerprint` | string | No | Stable client fingerprint, 8–256 characters; enables trusted-device (2FA skip) support |

```bash
curl -i -X POST http://localhost:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -H 'X-Plexichat-Token-Mode: bearer' \
  -d '{"username":"alice","password":"SecurePass123!"}'
```

Successful response (cookie mode — `token` is `null`; with the bearer opt-in
header it contains the raw token):

```json
{
  "status": "success",
  "token": null,
  "user": {
    "id": "123456789012345678",
    "username": "alice",
    "email": "alice@example.com",
    "avatar_url": null,
    "created_at": 1704067200,
    "email_verified": false,
    "totp_enabled": false,
    "age_verified": true,
    "badges": [],
    "deletion_status": "active",
    "deletion_at": null
  },
  "challenge_token": null,
  "methods": null,
  "expires_in": 604800
}
```

When 2FA is enabled and no trusted device is recognized:

```json
{
  "status": "two_factor_required",
  "token": null,
  "user": null,
  "challenge_token": "challenge_token_here",
  "methods": ["totp", "backup_code"],
  "expires_in": 300
}
```

`401 Invalid credentials` is returned for wrong credentials **and** for
locked, disabled, or unverified accounts — the route deliberately makes those
states indistinguishable (`src/api/routes/auth/login.py`). A malformed
fingerprint is rejected with `400`.

**Trusted devices.** Send the same `device_fingerprint` at login after
marking that device trusted with `POST /auth/devices/trust`; the 2FA challenge
is then skipped. A missing fingerprint is never trusted. Session lifetime is
read from the device's own expiry, using the `authentication.sessions` defaults
(`src/config_defaults_authentication.py`):

| Key | Default | Meaning |
|---|---|---|
| `expire_hours` | `168` | TTL for ordinary sessions (7 days) |
| `trusted_expire_hours` | `720` | TTL for trusted-device sessions (30 days) |
| `extend_on_activity` | `true` | Re-arm expiry on activity |
| `extend_threshold_hours` | `24` | Re-arm threshold for ordinary sessions |
| `trusted_extend_threshold_hours` | `168` | Re-arm threshold for trusted sessions |

## Complete two-factor authentication

### POST /auth/2fa

| Field | Type | Required | Description |
|---|---|---|---|
| `challenge_token` | string | Yes | The token from a `two_factor_required` response (max 512 chars) |
| `code` | string | Yes | 6-digit TOTP code or a backup code (6–8 chars) |

Backup codes are displayed as `XXXX-XXXX` (10 codes by default, 8 hex digits).
Submit the 8 digits **without** the dash: the route's `code` field accepts at
most 8 characters, while the verifier strips dashes before hashing
(`src/api/schemas/auth.py`, `src/core/auth/totp.py`).

```bash
curl -i -X POST http://localhost:8000/api/v1/auth/2fa \
  -H 'Content-Type: application/json' \
  -H 'X-Plexichat-Token-Mode: bearer' \
  -d '{"challenge_token":"challenge_token_here","code":"123456"}'
```

On success the response is a `LoginResponse` and a new HttpOnly cookie is set.
The route re-checks account state before issuing the session and revokes a
freshly created session if the account was locked or frozen in the meantime.

| Status | Meaning |
|---|---|
| `400` | Malformed challenge token or code |
| `401` | Invalid/expired challenge, invalid code, or account no longer active |
| `429` | Too many attempts (per-user or per-challenge limiter) |
| `500` | Internal error |

This endpoint is rate limited to 5 requests per 60 seconds
(`src/core/ratelimit/config.py`). See also
[Two-factor authentication](../end-user/two-factor-authentication.md).

## Manage two-factor authentication

All four endpoints require a user Bearer token (or a cookie-authenticated
session with the CSRF headers) and are rate limited to 5 requests per 60
seconds (`src/api/routes/auth/two_factor.py`,
`src/core/ratelimit/config.py`).

### GET /auth/2fa/status

```json
{ "enabled": false, "backup_codes_remaining": 0 }
```

`404` if the user no longer exists.

### POST /auth/2fa/enable

Body: `{"password": "<current password>"}`. Returns the enrollment data:

```json
{
  "secret": "JBSWY3DPEHPK3PXP",
  "qr_uri": "otpauth://totp/Plexichat:alice?secret=...",
  "backup_codes": ["A1B2-C3D4", "E5F6-G7H8"]
}
```

Defaults: 6-digit TOTP codes, 30-second interval, issuer `Plexichat`
(`authentication.totp`). Errors: `400` missing password, `401` wrong password,
`403` locked/disabled account, `404` user not found, `409` already enabled,
`429` rate limited.

### POST /auth/2fa/confirm

Body: `{"code": "123456"}` (exactly 6 digits). On success the current session
id is rotated and a fresh cookie is issued — a session minted before 2FA
existed must not survive the privilege transition. `400` for a bad format or
setup not started, `401` for an invalid code, `429` when rate limited.

### POST /auth/2fa/disable

Body: `{"password": "<current password>", "code": "<current TOTP or backup code>"}`.
Both fields are required. The current session id is rotated and the cookie is
reissued. `400` for missing fields or 2FA not enabled, `401` for a bad
password/code, `429` when rate limited.

## Manage devices

Endpoints in `src/api/routes/auth/devices.py` require a user token. Successful
trust/untrust changes are written to the shared audit sink.

### GET /auth/devices

```json
[
  {
    "id": "123456789012345678",
    "name": "Laptop",
    "device_type": "desktop",
    "trusted": true,
    "first_seen_at": 1704067200,
    "last_seen_at": 1735689600
  }
]
```

### PATCH /auth/devices/{device_id}

Body `{"name": "Laptop"}` (1–64 characters). `404` if the device is not the
user's.

### DELETE /auth/devices/{device_id}

Forgets the device and revokes every session created from it. `404` if not
found.

### POST /auth/devices/trust and POST /auth/devices/untrust

Body `{"fingerprint": "a1b2c3d4e5f6"}` (8–256 characters). Only a device the
account has already authenticated from can be trusted; an unknown fingerprint
returns `404`. Trusting a device allows it to skip the 2FA challenge at login;
untrusting removes that behavior.

## Sessions and revocation

### POST /auth/logout

Revokes the current session, closes that user's live WebSocket gateway
connections, and clears the session cookie (`__Host-plexichat_token` and the
legacy `plexichat_token`).

```bash
curl -i -X POST http://localhost:8000/api/v1/auth/logout \
  -H 'Authorization: Bearer YOUR_SESSION_TOKEN'
# -> {"success": true, "message": null}
```

### GET /auth/sessions

Lists the user's active sessions. `current` marks the one used for this
request.

```json
[
  {
    "id": "123456789012345678",
    "device_id": null,
    "ip_address": "192.168.1.1",
    "user_agent": "Mozilla/5.0 ...",
    "created_at": 1704067200,
    "expires_at": 1704672000,
    "last_activity": 1704153600,
    "current": true
  }
]
```

### DELETE /auth/sessions/{session_id}

Revokes one session (Snowflake ID from the list). `400` for a malformed ID,
`401` if unauthenticated, `404` if the session does not belong to the user.

### POST /auth/sessions/revoke-all

Body `{"except_current": true}` (default `true`). Returns
`{"success": true, "revoked_count": 3, "message": null}`. When the current
session is revoked, the cookie is cleared and the user's gateway sockets are
closed.

### POST /auth/refresh

Rotates the session token: the presented token is invalidated and a new one is
issued in the re-issued HttpOnly cookie. Supply either
`Authorization: Bearer <token>` or the cookie plus `X-Plexichat-Request: 1`
(and an allowed origin); cookie requests without the CSRF headers get `403`.
With the `X-Plexichat-Token-Mode: bearer` opt-in the new token also appears in
the body. The response is a `LoginResponse`. Errors: `401` invalid/expired
session, `403` CSRF validation failed. Rate limit: 30 requests per 60 seconds.

Note that other security transitions are revocation points too: enabling or
disabling 2FA rotates the current session id, and forgetting a device revokes
its sessions (`src/api/routes/auth/two_factor.py`, `devices.py`).

## Mint a WebSocket gateway ticket

### POST /auth/ws-ticket

Issues a short-lived, single-use ticket for the gateway handshake so the
long-lived session token is not exposed to the browser socket. Request it
immediately before connecting and pass it as `token` in `IDENTIFY`. Returns
`409` unless the token belongs to an interactive session (bot tokens have no
underlying session).

```bash
curl -i -X POST http://localhost:8000/api/v1/auth/ws-ticket \
  -H 'Authorization: Bearer YOUR_SESSION_TOKEN'
# -> {"ticket": "wst.example_ticket_value", "expires_in": 60}
```

Tickets are `wst.<id>.<secret>` and expire after 60 seconds
(`src/core/auth/managers/session/tickets.py`). The gateway endpoint is
`/gateway` (`src/api/websocket/gateway.py`); see the
[WebSocket connection guide](../websocket/connection.md) and
[client WebSocket guide](../client-development/websocket.md).

## Passwords and email verification

### GET /auth/password-requirements

Public endpoint describing the active password policy:

```json
{
  "min_length": 12,
  "max_length": 128,
  "require_uppercase": true,
  "require_lowercase": true,
  "require_digit": true,
  "require_special": true,
  "age_gate_enabled": false,
  "age_verification_type": "boolean",
  "minimum_age": 13,
  "docs_enabled": false
}
```

Values come from `authentication.password` and `authentication.accounts`
(`src/config_defaults_authentication.py`). Also see
[Password guidance](../end-user/password-guidance.md).

### POST /auth/password-reset/request

Body `{"email": "alice@example.com"}`. Always returns `200`
`{"success": true, "message": null}` to prevent account enumeration. Rate
limit: 3 requests per hour.

### POST /auth/password-reset/confirm

Body `{"token": "<token from email>", "new_password": "..."}`. The token is a
high-entropy credential (max 512 characters). Returns `200` on success;
`400` for a malformed token or weak password, `401` for an unknown/expired
token. Rate limit: 5 requests per 60 seconds. A successful password reset
also revokes the account's sessions.

### POST /auth/verify-email

Public. Body `{"token": "<token from email>"}` (max 512 characters). Returns
`{"success": true, "message": "Email verified"}`; an invalid or expired token
returns `400`. Rate limit: 5 requests per 60 seconds.

### POST /auth/resend-verification

Public. Body `{"email": "alice@example.com"}`. Enumeration-safe: always `200`
with the message "If that address belongs to an unverified account, a
verification email has been sent". Rate limit: 3 requests per hour.

## Sign in with OAuth / OIDC

Supported providers are `google`, `github`, `microsoft`, and `gitlab`
(`src/api/routes/auth/oauth_config.py`). PKCE with `S256` is used when the
provider supports it (all four do) and `oauth.pkce_enabled` is true (the
default); the browser generates and holds the verifier — the server never
mints one.

### GET /auth/oauth/{provider}/login

| Query parameter | Required | Description |
|---|---|---|
| `redirect_uri` | Yes | Must **exactly** equal an entry in `oauth.<provider>.allowed_redirect_uris`; the comparison does no slash, case, prefix, or substring normalization. Loopback origins are accepted only when `oauth.allow_localhost_redirects` is enabled. |
| `code_challenge` | Yes with PKCE | S256 challenge: 43–128 unreserved characters (`A-Z a-z 0-9 - . _ ~`). |
| `code_challenge_method` | No | `S256` if supplied; any other value returns `400`. |

Do **not** send `code_verifier` at this step; doing so returns `400`. The
response is:

```json
{
  "url": "https://accounts.google.com/o/oauth2/v2/auth?...",
  "auth_url": "https://accounts.google.com/o/oauth2/v2/auth?...",
  "state": "random_state_string"
}
```

A short-lived `HttpOnly` cookie named `plexichat_oauth_state` is set on
`${api_prefix}/auth/oauth` (default TTL 600 seconds). Errors: `400` for a
bad `redirect_uri`, challenge, or method; `404` for an unknown provider;
`429` when too many OAuth flows are pending; `500` if the provider is not
configured.

### POST /auth/oauth/{provider}/callback

| Field | Required | Description |
|---|---|---|
| `code` | Yes | Authorization code from the provider |
| `state` | Yes | Must match the stored state and the `plexichat_oauth_state` cookie |
| `redirect_uri` | Yes | Same URI used at initiation, re-checked against the allow-list |
| `code_verifier` | Yes with PKCE | Browser-held verifier, checked against the stored challenge |

```bash
curl -i -X POST http://localhost:8000/api/v1/auth/oauth/google/callback \
  -H 'Content-Type: application/json' \
  -H 'X-Plexichat-Token-Mode: bearer' \
  -d '{"code":"...","state":"...","redirect_uri":"https://app.example.com/callback","code_verifier":"..."}'
```

The server verifies state and cookie, verifies PKCE, exchanges the code at the
provider's token endpoint, validates any OIDC `id_token` (only `RS256`,
`ES256`, or `PS256`; checks `iss`, `aud`/`azp`, `exp`, `iat`, `nbf`, `sub`, and
the bound `nonce` for providers that support it), requires a verified email
address for the provider, and finally returns a `LoginResponse`. A 2FA
challenge can still be required. State/state-cookie/PKCE failures return `400`
with the uniform message "Security verification failed"; token exchange,
user-info, ID-token, and nonce failures return `401`; an unsupported provider
returns `404`. See the [OAuth integration guide](../client-development/oauth-integration.md)
and [OAuth scopes](../oauth-scopes.md). The scopes requested from identity
providers are defined in `oauth_config.py`; application authorization scopes
(`identify`, `email`, `guilds`, `messages.read`, and others) are catalogued in
the OAuth scopes page.

## Authenticate with passkeys (WebAuthn / FIDO2)

Passkey routes are defined in `src/api/routes/auth/passkeys.py`. Enrollment
and management require a user token; a bot token cannot register or manage a
passkey on its owner's account. Registration/authentication options and
completion endpoints are rate limited (see below). See also
[Passkeys](../end-user/passkeys.md).

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/auth/passkeys/options/register` | Get creation options. Optional body `{"device_name": "My YubiKey"}`. |
| `POST` | `/auth/passkeys/register` | Verify and store the credential from the authenticator. |
| `POST` | `/auth/passkeys/options/authenticate` | Get request options. `username` is optional — omit it for a discoverable/usernameless credential. |
| `POST` | `/auth/passkeys/authenticate` | Complete passkey login; returns `LoginResponse` (or a 2FA challenge) and sets the session cookie. |
| `GET` | `/auth/passkeys` | List the user's passkeys. |
| `DELETE` | `/auth/passkeys/{passkey_id}` | Revoke a passkey (`404` if not found). |
| `PATCH` | `/auth/passkeys/{passkey_id}` | Rename a passkey, body `{"name": "New Device Name"}` (`404` if not found). |

Registration and completion take `challenge_id` plus the WebAuthn
`credential` object. A successful `POST /auth/passkeys/register` returns a
`PasskeyResponse` with `id`, `credential_id`, `device_name`, `device_type`,
`created_at`, `last_used_at`, `backed_up`, and `revoked`. If WebAuthn support
is unavailable the options/completion routes return `503`.

## Rate limits

Authentication routes have additional per-route limits on top of the global,
per-user, and per-IP layers. Defaults are in `src/core/ratelimit/config.py`
(`DEFAULT_ROUTE_LIMITS`) and the per-route decorators in
`src/api/routes/auth/`; operators can change them in `config.yaml`.
Exceeding a limit returns `429` with rate-limit headers.

| Route | Default |
|---|---|
| `POST /auth/login` | 5 / 60 s (plus 20 / hour) |
| `POST /auth/register` | 3 / 60 s (plus 10 / hour, 20 / day) |
| `POST /auth/2fa`, `/2fa/enable`, `/2fa/confirm`, `/2fa/disable` | 5 / 60 s each |
| `POST /auth/password-reset/request` | 3 / hour |
| `POST /auth/password-reset/confirm` | 5 / 60 s |
| `POST /auth/verify-email` | 5 / 60 s |
| `POST /auth/resend-verification` | 3 / hour |
| `POST /auth/refresh` | 30 / 60 s |
| `POST /auth/ws-ticket` | 10 / 60 s |
| `/auth/passkeys/options/register` | 5 / 60 s |
| `/auth/passkeys/register` | 3 / 60 s |
| `/auth/passkeys/options/authenticate` | 10 / 60 s |
| `/auth/passkeys/authenticate` | 5 / 60 s |
| `GET /auth/passkeys` | 30 / 60 s |
| `DELETE` / `PATCH /auth/passkeys/{passkey_id}` | 10 / 60 s and 20 / 60 s |

See [Rate limits](../rate-limits.md) and the
[rate-limiting configuration](../deployment/configuration/config-rate-limiting.md).

## Related pages

* [API overview](index.md)
* [OAuth scopes](../oauth-scopes.md)
* [Rate limits](../rate-limits.md)
* [Two-factor authentication](../end-user/two-factor-authentication.md)
* [Passkeys](../end-user/passkeys.md)
* [Security logout](../end-user/security-logout.md)
* [OAuth integration](../client-development/oauth-integration.md)
* [WebSocket connection](../websocket/connection.md)
