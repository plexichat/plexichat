# Passkeys (WebAuthn / FIDO2)

Passkeys let a user sign in to Plexichat without a password. A passkey is a
public/private key pair created by a device or a hardware security key: the
private key stays on the authenticator, and the server stores only the public
key. Plexichat implements the WebAuthn/FIDO2 registration and authentication
ceremonies with the Python `webauthn` library (`src/core/auth/passkeys.py`).

> **Availability.** Passkey support requires the `webauthn` package to be
> importable. If it is not installed the server logs a warning at import time
> and refuses passkey work at use time: the option and verification endpoints
> return `503`, `GET /passkeys` returns an empty list, and revoke/rename return
> `404`. Password and TOTP sign-in are unaffected.

## How passkeys work

1. The server issues a random 32-byte challenge and returns WebAuthn options
   plus a `challenge_id`.
2. The authenticator signs the challenge, bound to the server's relying-party
   ID (`rp_id`) and expected `origin`.
3. The server verifies the signature with the stored public key, checks the
   origin and signature counter, and consumes the challenge.

Because the credential is scoped to an origin, it cannot be used on a look-alike
site. A passkey is a **first factor**: if the account also has TOTP enabled, a
successful passkey assertion is followed by a second-factor challenge.

## Configure passkeys

Defaults are declared in `src/config_defaults_authentication.py` under
`authentication.passkeys`:

| Key | Default | Purpose |
|---|---|---|
| `enabled` | `true` | Declared feature flag. Runtime availability is determined by whether `webauthn` imports (`WEBAUTHN_AVAILABLE`). |
| `rp_name` | `Plexichat` | Relying-party display name. |
| `rp_id` | `${PASSKEY_RP_ID:-localhost}` | Relying-party ID. The `PASSKEY_RP_ID` environment variable overrides it. |
| `origin` | `${PASSKEY_ORIGIN:-http://localhost}` | Expected WebAuthn origin. The `PASSKEY_ORIGIN` environment variable overrides it. |
| `challenge_ttl_seconds` | `300` | Lifetime of registration and authentication challenges. |
| `cleanup_interval_hours` | `24` | Interval used for pruning expired challenge rows. |

```yaml
authentication:
  passkeys:
    enabled: true
    rp_name: "Plexichat"
    rp_id: "example.com"
    origin: "https://example.com"
    challenge_ttl_seconds: 300
    cleanup_interval_hours: 24
```

Set `rp_id` and `origin` explicitly when the server sits behind a
TLS-terminating proxy (nginx, Cloudflare). Verification compares the assertion
against `rp_id` and `origin` (falling back to `https://<rp_id>` only when the
origin key is absent), so a mismatch rejects the assertion. Use `https://` in
production; the `http://localhost` default is for local development.

All examples below use `/api/v1` as the API prefix (`config.api_prefix`, default
`/api/v1`). The auth router is mounted at `/auth`, so passkey routes live under
`/api/v1/auth/passkeys`.

## Register a passkey

Registration requires an authenticated **user** token. Bot tokens are rejected
by `require_user_token`, because a bot token's user ID is its human owner and
must not be allowed to enrol a new credential on that account.

### 1. Get registration options

```bash
curl -X POST "$BASE_URL/api/v1/auth/passkeys/options/register" \
  -H "Authorization: Bearer $USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"device_name": "My laptop"}'
```

`device_name` is optional; when omitted (or empty) the stored name is
`Unknown Device`. The response contains `challenge_id` and `options`, a
`PublicKeyCredentialCreationOptions` JSON object. Already-registered,
non-revoked credentials are supplied in `excludeCredentials` so the same
authenticator cannot be enrolled twice.

Rate limit: 5 requests per 60 seconds.

### 2. Complete registration

Pass the `challenge_id` and the authenticator's credential response to the
browser's `navigator.credentials.create()` result:

```bash
curl -X POST "$BASE_URL/api/v1/auth/passkeys/register" \
  -H "Authorization: Bearer $USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"challenge_id": "'$CHALLENGE_ID'", "credential": '"$CREDENTIAL_JSON"'}'
```

The response is a `PasskeyResponse` with `id`, `credential_id`,
`device_name`, `device_type`, `created_at`, `last_used_at`, `backed_up`, and
`revoked`. On success the account's `passkey_enabled` flag is set.

Rate limit: 3 requests per 60 seconds. Failures return `400` (invalid or
expired challenge, user mismatch, or verification failure), `404`-style
authorization errors are handled by the token guard, or `503` if passkey
support is unavailable.

The challenge is consumed **only after** verification succeeds, using a
conditional `UPDATE ... WHERE used = 0` so it is single-use and race-free.
Unknown, expired, or already-used challenges are rejected with
`Invalid or expired challenge` / `Challenge expired`. Register at least two
passkeys to avoid locking yourself out if a device is lost.

## Sign in with a passkey

Both authentication endpoints are public; no token is required.

### 1. Get authentication options

```bash
curl -X POST "$BASE_URL/api/v1/auth/passkeys/options/authenticate" \
  -H "Content-Type: application/json" \
  -d '{"username": "alice"}'
```

`username` is optional and may be a username or email address. When supplied,
the response restricts `allowCredentials` to that account's non-revoked
credential IDs. To prevent account enumeration, unknown users and known users
with no passkeys receive one random dummy credential, the endpoint always
returns `200`, and the server performs equivalent database work for both
cases. This behaviour is unconditional: the old
`authentication.passkeys.dummy_credential` opt-out was retired because
disabling the dummy reintroduced the enumeration oracle.

Omit `username` to request a discoverable (usernameless) credential flow.

Rate limit: 10 requests per 60 seconds.

### 2. Complete authentication

```bash
curl -X POST "$BASE_URL/api/v1/auth/passkeys/authenticate" \
  -H "Content-Type: application/json" \
  -d '{"challenge_id": "'$CHALLENGE_ID'", "credential": '"$CREDENTIAL_JSON"'}'
```

Verification checks the assertion against the stored public key, the expected
`rp_id` and `origin`, and the current signature counter. The challenge is then
consumed atomically, and `sign_count` and `last_used_at` are updated on the
credential row.

Rate limit: 5 requests per 60 seconds.

The outcome depends on the account:

* **No TOTP enabled** — the response has `status: "success"`. The session is
  set as an `HttpOnly` cookie. The raw token is echoed in the body only when
  the request includes `X-Plexichat-Token-Mode: bearer`; otherwise use the
  cookie.
* **TOTP enabled** — the response has
  `status: "two_factor_required"`, a `challenge_token`, `methods:
  ["totp", "backup_code"]`, and `expires_in: 300`. Complete sign-in within
  that window with `POST /api/v1/auth/2fa`.

Failures return `401` for invalid credentials, `403` for a locked or
scheduled-for-deletion account, `503` when passkey support is unavailable, and
`500` for unexpected internal states.

## Manage passkeys

All management endpoints require a user token and reject bot tokens.

### List

```bash
curl "$BASE_URL/api/v1/auth/passkeys" \
  -H "Authorization: Bearer $USER_TOKEN"
```

Returns active (`revoked = 0`) passkeys, newest first. Each entry contains:

| Field | Meaning |
|---|---|
| `id` | Internal snowflake ID. |
| `credential_id` | Base64url-encoded credential ID. |
| `device_name` | Supplied name or `Unknown Device`. |
| `device_type` | `platform` or `cross-platform`, if the authenticator reported one. |
| `created_at` | Registration timestamp (milliseconds since epoch). |
| `last_used_at` | Last successful authentication, or `null`. |
| `backed_up` | Whether the authenticator reported the credential as backed up at registration. |
| `revoked` | `false`; revoked rows are filtered out. |

Rate limit: 30 requests per 60 seconds.

### Rename

```bash
curl -X PATCH "$BASE_URL/api/v1/auth/passkeys/$PASSKEY_ID" \
  -H "Authorization: Bearer $USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "Work laptop"}'
```

The name must be 1–100 characters. Returns `404` when the passkey does not
exist, is revoked, or belongs to another user.

Rate limit: 20 requests per 60 seconds.

### Revoke

```bash
curl -X DELETE "$BASE_URL/api/v1/auth/passkeys/$PASSKEY_ID" \
  -H "Authorization: Bearer $USER_TOKEN"
```

Returns `404` if the passkey does not exist or is already revoked. Revocation
is a soft delete (`revoked = 1`) and has these side effects:

* Every session for the user is revoked (`auth_sessions.revoked = 1`). A
  passkey is a first factor, so a token minted from a lost or stolen key must
  not remain valid until natural expiry.
* The `token_verify:*` verdict cache is invalidated so a revoked session
  cannot keep answering from a warm cache entry.
* If no active passkeys remain, `passkey_enabled` is cleared on the account.
* A `PASSKEY_REVOKED` audit event is written.

Rate limit: 10 requests per 60 seconds.

## Data model

`PasskeyManager._ensure_tables()` creates the tables on first use:

* `auth_passkeys` — `id`, `user_id`, `credential_id` (unique),
  `credential_public_key`, `sign_count`, `device_type`, `device_name`,
  `aaguid`, `transports`, `backed_up`, `created_at`, `last_used_at`, `revoked`,
  with a foreign key to `auth_users(id)` and indexes on `user_id` and
  `credential_id`.
* `auth_passkey_challenges` — `id`, `challenge_id` (unique), `user_id`,
  `challenge_type` (`registration` or `authentication`), `challenge`,
  `device_name`, `expires_at`, `used`, `created_at`, with an index on
  `expires_at`.

Older installations gain the additive `auth_users` columns `passkey_enabled`
and `webauthn_user_handle`.

## Backup and recovery

Some authenticators sync passkeys through iCloud Keychain, Google Password
Manager, or a password manager. `backed_up` records what the authenticator
reported at registration and is never updated afterwards. A device-bound
passkey is lost with the device, so keep a password or a second passkey as a
backup. If you lose every passkey, use password reset (when email is
configured) or ask a server administrator to recover the account.

## Troubleshoot

| Symptom | What to check |
|---|---|
| Endpoints return `503` | The `webauthn` Python package is not installed. Install it and restart the server. |
| Registration fails with `400` | Start a fresh options request; the challenge may have expired or been consumed, or the browser's origin may not match `origin`. |
| Authentication fails | Confirm the challenge is unused and unexpired, and that the credential is not revoked. A rotated counter or mismatched origin also fails verification. |
| User enumeration concerns | The options endpoint always returns a single dummy credential for unknown or passkey-less users; this is intentional and cannot be disabled. |
| Sign-in stops at `two_factor_required` | Complete `POST /api/v1/auth/2fa` with a TOTP code or backup code within 300 seconds. |
| Lost device | Sign in with another device or your password and revoke the lost passkey; revocation also retires all sessions. |

## Related documentation

* [Password guidance](./password-guidance.md)
* [Two-factor authentication](./two-factor-authentication.md)
* [Authentication API](../api/authentication.md)
* [Security overview](../security.md)
