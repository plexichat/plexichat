# Two-factor authentication (2FA)

Two-factor authentication adds a second verification step to sign-in. Even if someone learns your password, they cannot create a session without a current code from your authenticator app or an unused backup code.

Plexichat implements TOTP with `pyotp` in `src/core/auth/totp.py`. Setup, confirmation, completion, disable and status are implemented in `src/core/auth/managers/twofactor.py` and exposed by `src/api/routes/auth/two_factor.py`. All paths below assume the default API prefix `/api/v1` (configurable as `api.api_prefix`).

## Defaults and terms

The values below come from `authentication.totp` in `src/config_defaults_authentication.py`, merged over the code defaults in `src/core/auth/totp.py`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `digits` | 6 | authenticator codes are six ASCII decimal digits |
| `interval` | 30 | seconds per TOTP step |
| `issuer` | `Plexichat` | label in the generated `otpauth://` URI |
| `backup_code_count` | 10 | codes generated at setup |
| `backup_code_length` | 8 | hex characters; values below 8 are clamped to 8 |

Two limits are code defaults rather than config keys:

- Verification uses `valid_window=1`, so the code from the previous, current and next 30-second step is accepted. This is the `window` argument of `verify_totp_code()`, not a `totp` config setting.
- A challenge accepts at most 3 attempts (`totp.max_attempts`, default 3, read in `src/core/auth/managers/twofactor.py`). The per-user guessing limiter allows 5 attempts in 300 seconds.

Backup codes are displayed as `XXXX-XXXX` (eight hex characters plus a dash). Only SHA-256 hashes of the dash-stripped, lower-cased value are stored; the plaintext is shown once, at setup.

## How codes are protected against reuse

`verify_totp_code()` first checks the code cryptographically, then claims a replay key shaped as `user:code:p:<purpose>:a:<actor>` with a 90-second TTL. The purpose separates setup (`setup_2fa`), disable (`disable_2fa`) and login (`login`), so a code obtained for one operation cannot authorize another.

The claim is single-winner and shared across workers: it uses a Valkey `SET NX` claim when available, otherwise an atomic insert into `auth_totp_replay`, and only falls back to a bounded process-local cache when neither backend is available. The verifier also claims every code in the accepted window atomically, so two different still-valid codes cannot authorize two separate step-ups within one validity window. Non-ASCII digit strings are rejected.

Backup codes are compared against all stored hashes in constant time. A matching code is removed with a compare-and-set update, so two concurrent requests cannot spend the same code twice.

## Set up 2FA

You must be signed in; every step requires a user token. The UI equivalent is **Settings > Security**.

### 1. Start setup

`POST /api/v1/auth/2fa/enable` with `{"password": "..."}`. Rate limit: 5 requests per 60 seconds.

The route re-verifies your password through `auth.verify_user_password` without creating a throwaway session. It returns `409` if 2FA is already enabled and `401` if the password is wrong. On success the response contains:

- `secret` — the base32 TOTP secret, encrypted at rest in `auth_users.totp_secret_encrypted`
- `qr_uri` — an `otpauth://` provisioning URI for the QR code
- `backup_codes` — the ten one-time codes

### 2. Add the account to your authenticator app

Scan the QR code, or enter `secret` manually. The app will show a six-digit code that changes every 30 seconds.

### 3. Confirm setup

`POST /api/v1/auth/2fa/confirm` with `{"code": "123456"}` (exactly six characters). Rate limit: 5 requests per 60 seconds; the core also allows 5 attempts per 300 seconds per user.

The server decrypts the pending secret and verifies the code with purpose `setup_2fa`, then:

- revokes all other sessions (the confirming session is preserved by the manager and then rotated by the route),
- retires all trusted-device flags,
- closes live gateway connections,
- sets `totp_enabled = 1` and writes an audit event,
- rotates the confirming session ID and re-issues the `HttpOnly` cookie.

Until this step succeeds, 2FA is not active.

### 4. Save your backup codes

Copy the ten codes from step 1 and store them in a password manager or an offline copy. Each code works once; only SHA-256 hashes are kept on the server.

## Sign in with 2FA

1. `POST /api/v1/auth/login` with your username and password. When 2FA is enabled, the response is:

   ```json
   {
     "status": "two_factor_required",
     "challenge_token": "...",
     "methods": ["totp", "backup_code"],
     "expires_in": 300
   }
   ```

   A device you have explicitly marked trusted (with a fingerprint the server has already seen) skips this step and receives a session directly.

2. `POST /api/v1/auth/2fa` with `{"challenge_token": "...", "code": "123456"}`. Rate limit: 5 requests per 60 seconds.

   For a backup code, send the eight hex characters **without** the dash: the HTTP `code` field accepts at most 8 characters. The core verifier ignores case and dashes, but the REST field limit means the undashed form is the one to send.

   The challenge is stored in `auth_2fa_challenges`, expires after 300 seconds, is single-use, and is bound to the IP and user agent recorded when it was minted via keyed blind indexes. If the caller presents an IP or user agent for which no usable stored index exists, completion is refused.

3. The server checks the challenge hash and expiry, the per-user limit (5 attempts / 300 seconds) and the per-challenge limit (3 attempts), then re-checks account state: locked, frozen, email verification if required, and 2FA still enabled. It verifies a TOTP code with purpose `login` or consumes an unused backup code, marks the challenge used, and creates a new session.

The success response sets the `HttpOnly` `plexichat_token` cookie (`Secure` by default, `SameSite=Lax`); `expires_in` mirrors its Max-Age. The JSON body carries no raw token unless the client explicitly opts in with `X-Plexichat-Token-Mode: bearer`. A wrong or expired challenge returns `401`; an exhausted rate limit returns `429`.

### Passkey sign-in

A passkey is a first factor only. When `totp_enabled` is true, a successful WebAuthn verification returns the same `two_factor_required` challenge, which you complete at `POST /api/v1/auth/2fa`. See [Passkeys](./passkeys.md).

## Manage 2FA

### Check status

`GET /api/v1/auth/2fa/status` returns `{"enabled": true|false, "backup_codes_remaining": number}`. Requires a user token.

### Disable 2FA

`POST /api/v1/auth/2fa/disable` with `{"password": "...", "code": "123456"}`. The code must be a current six-digit TOTP code. Rate limit: 5 requests per 60 seconds; the core also allows 5 attempts per 300 seconds per user.

The server verifies the password and the TOTP code with purpose `disable_2fa`, then clears `totp_secret_encrypted` and `backup_codes_hash`, sets `totp_enabled = 0`, revokes all other sessions and closes their gateway sockets, writes an audit event, and rotates the current session ID with a fresh cookie. The current session remains usable under its new ID.

### Replace backup codes

Setup generates a fresh set of ten codes each time, so disable and re-enable 2FA to replace a lost or exhausted set. The auth manager also exposes `regenerate_backup_codes(user_id, password)`, which requires 2FA to be enabled and a correct password and invalidates the old hashes; the committed HTTP routes do not expose a self-service endpoint for it.

## Manage active sessions

2FA and sessions are separate controls.

- `GET /api/v1/auth/sessions` lists `id`, `device_id`, `ip_address`, `user_agent`, `created_at`, `expires_at`, `last_activity` and `current`. In the UI this is **Settings > Sessions**.
- `DELETE /api/v1/auth/sessions/{session_id}` revokes one session.
- `POST /api/v1/auth/sessions/revoke-all` with `{"except_current": true}` keeps the current session; `false` revokes everything, closes gateway sockets and clears the cookie.

Enabling or disabling 2FA also revokes other sessions as described above.

### Session duration

From `authentication.sessions` in `src/config_defaults_authentication.py`:

| Setting | Default |
| --- | --- |
| `expire_hours` | 168 (7 days) |
| `trusted_expire_hours` | 720 (30 days) |
| `absolute_timeout_hours` | 720 (30 days, hard ceiling from creation) |
| `extend_on_activity` | `true` |
| `extend_threshold_hours` | 24 (`0` extends on every activity) |
| `trusted_extend_threshold_hours` | 168 |
| `max_per_user` | 10 |

Idle extension never moves a session past `absolute_timeout_hours`. The cookie Max-Age and the response `expires_in` are derived from the session's own `expires_at`, so trusted-device sessions are not cut short at the shared default.

## Trusted devices

A trusted device skips the 2FA prompt on password login. Trust is stored server-side and matched against the fingerprint your client sends; a missing fingerprint is never trusted, and only a device the account has already authenticated from can be trusted.

- `GET /api/v1/auth/devices` — list devices, including `trusted`, `first_seen_at` and `last_seen_at`.
- `POST /api/v1/auth/devices/trust` with `{"fingerprint": "..."}` — `404` for an unknown fingerprint.
- `POST /api/v1/auth/devices/untrust` with the same body.
- `DELETE /api/v1/auth/devices/{device_id}` — forget the device and revoke every session created from it.

Enabling 2FA retires existing trusted flags, so re-trust devices afterwards. When 2FA is disabled there is no challenge to skip. Only trust hardware you control.

## Troubleshoot

### Lost authenticator app

If you still have a working authenticator, sign in normally, disable 2FA with your password and a current code, then re-enable it and save the new codes. If you cannot produce a TOTP code, sign in with a backup code (eight hex characters, no dash, via HTTP) and repeat those steps. With neither factor available, contact your server administrator.

### Backup codes not working

- Send the eight hex characters without the dash; the REST field accepts at most 8 characters.
- Each code is single-use; check the remaining count with `GET /api/v1/auth/2fa/status`.
- If all are used, disable and re-enable 2FA, or contact your administrator.

### Code not accepted

- Wait for the next 30-second step and submit the fresh code.
- Make sure the device clock is synchronized automatically.
- Confirm the authenticator was seeded with the `secret` from setup, not another account.
- Repeated failures produce `429`; wait for the limiter window to reset.

### Locked out

If you have neither the authenticator nor backup codes, contact your server administrator. The TOTP secret is encrypted at rest and cannot be recovered through the API; account recovery follows server policy.

## Security best practices

- Lock your phone and authenticator app with biometrics or a PIN.
- Never share QR codes or backup codes; keep them in a password manager plus an offline copy.
- Revoke sessions for any lost or stolen device at **Settings > Sessions**.
- Avoid long session lifetimes and trusted devices on public or shared computers.
- Treat enabling 2FA as a credential change: other sessions and previously trusted devices are invalidated.

## Related documentation

- [Password guidance](./password-guidance.md)
- [Passkeys](./passkeys.md)
- [Security logout](./security-logout.md)
- [Authentication API](../api/authentication.md)
- [Admin security guide](../admin/security.md)
