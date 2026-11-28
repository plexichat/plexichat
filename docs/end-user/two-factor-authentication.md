# Two-factor authentication (2FA)

Two-factor authentication (2FA) adds a second verification step to password
sign-in. Even if someone learns your password, they cannot get into your
account without a current code from your authenticator app or an unused backup
code.

Plexichat implements TOTP (time-based one-time passwords) with `pyotp`, so any
TOTP-compatible authenticator app works — for example Google Authenticator,
Authy, Aegis, or 1Password. A passkey counts as a *first* factor only: if 2FA
is enabled, you still complete the same second-factor step after a successful
passkey sign-in.

All paths below assume the default API prefix `/api/v1` and the default user
auth router mount `/auth`. A deployment can change the prefix through
`api_prefix`; an admin panel may be mounted at a different `admin.path`.

## How it works

| Piece | What the committed code does |
| --- | --- |
| TOTP secret | A base32 secret from `pyotp.random_base32()`, encrypted with the server's data-encryption helper and stored in `auth_users.totp_secret_encrypted`. It is never returned again after setup. |
| Parameters | `authentication.totp` in the configuration: issuer `Plexichat`, 6 digits, 30-second interval, 10 backup codes, 8 characters per code (defaults in `src/config_defaults_authentication.py`). |
| Clock drift | Verification uses `valid_window=1`, which accepts the current 30-second step and one step on either side (three possible codes). Keep your device clock synchronized. |
| Replay protection | Each verification marks the `(user, code, purpose, actor)` as single-use for 90 seconds. The server also atomically claims the whole accepted step range, so a *different* still-valid code cannot authorize a second action. The claim prefers the shared Valkey cache, then a shared database claim table, then a bounded process-local cache. |
| Backup codes | Ten random `XXXX-XXXX` codes (four uppercase hex characters, a dash, four more), generated with `os.urandom`. Only salt-free SHA-256 hashes of the dash-stripped, lowercased codes are stored in `auth_users.backup_codes_hash`. |
| Input grammar | Codes must be ASCII digits. Unicode digit look-alikes are rejected so they cannot bypass the replay cache. |

A backup code works with or without the dash at the hashing layer, but the HTTP
request schema limits the `code` field to 6–8 characters. **Send backup codes
without the dash** (the eight hex characters only); a nine-character
`XXXX-XXXX` string is rejected before verification.

## Before you start

- Be signed in to the account you want to protect.
- Know your current account password — setup re-verifies it.
- Have an authenticator app ready.
- Plan to store the backup codes somewhere you can reach when your phone is
  unavailable.

## Set up 2FA

### 1. Begin setup

Send your current password. The server re-checks it without creating a
throwaway session.

```bash
curl -sS -X POST https://chat.example.com/api/v1/auth/2fa/enable \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <your_session_token>' \
  -d '{"password":"<current password>"}'
```

A successful response contains:

- `secret` — the base32 TOTP seed.
- `qr_uri` — an `otpauth://` provisioning URI for your authenticator app.
- `backup_codes` — the one-time recovery codes.

This endpoint is rate limited to 5 requests per 60 seconds. It returns `400`
when the password is missing, `401` for a wrong password, `403` for a locked or
disabled account, `404` if the user is not found, `409` if 2FA is already
enabled, and `429` when the rate limit is hit.

### 2. Add the account to your authenticator app

1. Open your app and choose **Add account** or **+**.
2. Scan the QR code (or choose **Enter key** and paste `secret` manually).
3. The app begins producing a six-digit code that changes every 30 seconds.

Treat `secret` and `qr_uri` like passwords: they encode the same credential.

### 3. Confirm the setup

Enter the current six-digit code to finish enabling 2FA:

```bash
curl -sS -X POST https://chat.example.com/api/v1/auth/2fa/confirm \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <your_session_token>' \
  -d '{"code":"123456"}'
```

The code must be exactly six digits. The endpoint is rate limited to 5 requests
per 60 seconds; the underlying verifier also allows 5 attempts per 300 seconds
per user and 3 attempts per setup attempt. A wrong code returns `401`, and an
exhausted budget returns `429`.

Confirming 2FA is a credential transition. On success the server:

- sets `totp_enabled = 1`;
- revokes every other session for the account and retires any trusted devices,
  so a token issued before 2FA existed cannot bypass the new factor;
- closes live gateway connections and rotates your current session identifier,
  returning a fresh session cookie;
- writes an audit event and emits a security alert.

Expect to sign in again on your other devices.

### 4. Save your backup codes

Copy the `backup_codes` from step 1 into a password manager or a secure offline
location. Each code works once; verification consumes it with a conditional
database update so two simultaneous attempts cannot both spend the same code.
The server keeps only hashes, so a lost code cannot be recovered from the
database.

## Sign in with 2FA

### Password sign-in

Submit your credentials to `POST /api/v1/auth/login`:

```bash
curl -sS -X POST https://chat.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"<password>"}'
```

When 2FA is enabled (and the device has not been trusted), the response is:

```json
{
  "status": "two_factor_required",
  "token": null,
  "user": null,
  "challenge_token": "<challenge>",
  "methods": ["totp", "backup_code"],
  "expires_in": 300
}
```

The challenge is stored in `auth_2fa_challenges` with a hashed token and a
five-minute expiry. Its record binds the client IP and user agent as blind
indexes at creation time, so complete the challenge from the same network and
browser context.

Finish the sign-in with either a TOTP code or an unused backup code:

```bash
curl -sS -X POST https://chat.example.com/api/v1/auth/2fa \
  -H 'Content-Type: application/json' \
  -d '{"challenge_token":"<challenge>","code":"123456"}'
```

The server validates the challenge (unused, unexpired, matching hash and client
context), applies the shared per-user limit (5 attempts per 300 seconds) and the
per-challenge limit (3 attempts), then verifies a TOTP code or consumes a backup
code. It re-checks account state at this point, so an account that was locked or
frozen after the challenge was issued cannot exchange it for a session.

On success the server creates a session and returns it to browsers as the
Http-only cookie `plexichat_token` (`Secure` by default, `SameSite=Lax`,
`Path=/`, with `Max-Age` matching the real session lifetime). The JSON body
carries `status: "success"`, `expires_in`, and the user; the raw token appears
there **only** when the caller opts in with the header
`X-Plexichat-Token-Mode: bearer`. Non-browser clients can use that header to
receive the bearer token explicitly.

Errors: `400` for malformed input, `401` for an invalid/expired challenge, an
invalid code, or a changed account state, `429` when an attempt budget is
exhausted, and `500` for an internal error.

### Passkey sign-in

A passkey verifies possession of the hardware credential but is only the first
factor. If `totp_enabled` is set, passkey verification returns the same
`two_factor_required` response (`methods: ["totp", "backup_code"]`,
`expires_in: 300`), and you complete `POST /api/v1/auth/2fa` exactly as after a
password login.

## Check your 2FA status

```bash
curl -sS https://chat.example.com/api/v1/auth/2fa/status \
  -H 'Authorization: Bearer <your_session_token>'
```

The response reports `enabled` and `backup_codes_remaining`. The endpoint
requires a user token and returns `404` if the user cannot be found.

## Disable 2FA

```bash
curl -sS -X POST https://chat.example.com/api/v1/auth/2fa/disable \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <your_session_token>' \
  -d '{"password":"<current password>","code":"123456"}'
```

Both your password and a current TOTP code (or an eight-character backup code)
are required. This endpoint is rate limited to 5 requests per 60 seconds and
shares the per-user 5-per-300-seconds verifier budget. A wrong password or code
returns `401`; disabling when 2FA is not enabled returns `400`.

On success the server clears `totp_secret_encrypted` and `backup_codes_hash`,
sets `totp_enabled = 0`, revokes all *other* sessions, rotates the current
session identifier, and reissues the session cookie. It also writes an audit
event and emits a security alert.

## Backup-code regeneration

The committed user auth router does **not** expose a self-service regeneration
endpoint. The server-side function
`regenerate_backup_codes(user_id, password)` verifies your password and
replaces all remaining codes, but it is not wired to a user-facing route; the
similar admin endpoint (`/api/v1/admin/auth/2fa/regenerate-backup-codes`) is for
admin OTP accounts, not user accounts.

For an ordinary account, disable and re-enable 2FA to get a fresh set of ten
codes, or contact your server administrator if you cannot sign in.

## Sessions

2FA and session management are separate: each successful sign-in (including a
2FA completion) creates a session.

| Action | Endpoint |
| --- | --- |
| List active sessions | `GET /api/v1/auth/sessions` |
| Revoke one session | `DELETE /api/v1/auth/sessions/{session_id}` |
| Revoke several / all | `POST /api/v1/auth/sessions/revoke-all` with `{"except_current": true}` |

The list shows each session's id, device id, IP address, user agent, creation
time, expiry, last activity, and whether it is the current session. Setting
`except_current` to `false` revokes the current session as well and clears the
cookie.

Session lifetime comes from `authentication.sessions`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `expire_hours` | `168` | Base lifetime (7 days). |
| `absolute_timeout_hours` | `720` | Hard ceiling from session creation (30 days); idle extension cannot exceed it. |
| `extend_on_activity` | `true` | Extend the expiry when the session is active. |
| `extend_threshold_hours` | `24` | Extend when within this window of expiry; `0` extends on every activity. |
| `max_per_user` | `10` | Maximum concurrent active sessions. |
| `trusted_expire_hours` | `720` | Lifetime used for sessions on a trusted device (30 days). |
| `trusted_extend_threshold_hours` | `168` | Extension threshold for trusted-device sessions. |

## Trusted devices

A device you explicitly mark as trusted skips the 2FA prompt on future password
logins. Trust is a server-side property of a device your account has already
signed in from — it is never granted by a client claim, and a request with no
device fingerprint can never be trusted.

| Action | Endpoint |
| --- | --- |
| List devices with trust status | `GET /api/v1/auth/devices` |
| Trust a known fingerprint | `POST /api/v1/auth/devices/trust` with `{"fingerprint":"..."}` |
| Remove trust | `POST /api/v1/auth/devices/untrust` with `{"fingerprint":"..."}` |
| Forget a device | `DELETE /api/v1/auth/devices/{device_id}` |
| Rename a device | `PATCH /api/v1/auth/devices/{device_id}` |

The login request carries the fingerprint as `device_fingerprint` (8–256
characters). Only a fingerprint already present for your account can be
trusted; trusting an unknown one fails. Removing trust also revokes sessions on
that device, and forgetting a device revokes every session created from it.

Enabling or disabling 2FA retires trusted-device status, so re-trust a device
afterwards if you want the skip again. Only mark devices you control, and never
trust a shared or public computer. When 2FA is disabled there is no challenge to
skip, so trust has no effect on sign-in (it still affects session lifetime).

## Troubleshoot

**Lost your authenticator app.** Sign in with a backup code (without the dash),
then disable and re-enable 2FA to enroll a new app and get new codes.

**Backup code rejected.** Submit the eight hex characters without the dash.
Each code works once, and all remaining hashes are checked with a constant-time
comparison. If you have used every code, disable and re-enable 2FA or contact an
administrator.

**TOTP code rejected.** Wait for the next 30-second interval and try the fresh
code. Make sure the device clock is set automatically, and confirm the app was
enrolled with the current secret (re-enroll if necessary). Non-ASCII digit
spellings are deliberately rejected.

**`two_factor_required` again immediately.** The five-minute challenge is bound
to the IP address and user agent that created it; finish it from the same
context. A new login mints a new challenge.

**Too many attempts (`429`).** The verifier allows 5 guessed codes per 300
seconds for the user and 3 per challenge setup attempt, and each 2FA route is
additionally limited to 5 requests per 60 seconds. Wait and retry.

**Locked out with no codes.** An administrator cannot decrypt your TOTP secret,
but can help with account recovery according to your server's policy.

## Security best practices

- Lock your phone and authenticator app with biometrics or a PIN.
- Store backup codes in a password manager plus one secure offline copy; never
  share or reuse them.
- Revoke unknown sessions at **Settings > Sessions** (or `GET`/`DELETE
  /api/v1/auth/sessions`) if you notice sign-ins you do not recognize.
- Avoid long session lifetimes and trusted devices on shared computers.
- Complete 2FA challenges over the same network and browser you started them
  from; the server enforces that binding.

## Reference

### Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/auth/2fa/enable` | Start setup; re-verify password; return secret, QR URI, backup codes. |
| `POST` | `/api/v1/auth/2fa/confirm` | Confirm with a six-digit code; enable 2FA. |
| `GET` | `/api/v1/auth/2fa/status` | Read enabled state and remaining backup codes. |
| `POST` | `/api/v1/auth/2fa/disable` | Disable with password and a current code. |
| `POST` | `/api/v1/auth/2fa` | Complete a login/passkey challenge. |
| `POST` | `/api/v1/auth/login` | First factor; may return `two_factor_required`. |
| `GET` | `/api/v1/auth/sessions` | List active sessions. |
| `DELETE` | `/api/v1/auth/sessions/{session_id}` | Revoke one session. |
| `POST` | `/api/v1/auth/sessions/revoke-all` | Revoke sessions in bulk. |
| `GET` | `/api/v1/auth/devices` | List known devices and trust status. |
| `POST` | `/api/v1/auth/devices/trust` | Trust a known device fingerprint. |
| `POST` | `/api/v1/auth/devices/untrust` | Remove device trust. |
| `DELETE` | `/api/v1/auth/devices/{device_id}` | Forget a device and revoke its sessions. |

### Source files

- `src/core/auth/totp.py` — TOTP, backup codes, and replay protection.
- `src/core/auth/managers/twofactor.py` — setup, confirm, disable, challenge
  completion, and status logic.
- `src/core/auth/managers/session/login.py` — challenge issuance and the
  trusted-device skip.
- `src/api/routes/auth/two_factor.py`, `login.py`, `sessions.py`, `devices.py` —
  HTTP endpoints and their validation.
- `src/config_defaults_authentication.py` — `authentication.totp` and
  `authentication.sessions` defaults.

### Related documentation

- [Password guidance](./password-guidance.md)
- [Passkeys](./passkeys.md)
- [End-user guide index](./index.md)
- [Authentication configuration](../deployment/configuration/config-authentication.md)
- [Authentication API reference](../api/authentication.md)
