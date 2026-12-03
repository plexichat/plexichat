# Two-factor authentication (2FA)

Two-factor authentication (2FA) adds a second verification step to your Plexichat account. With 2FA enabled, knowing your password alone is not enough to sign in: a sign-in also needs a current authenticator code or an unused backup code.

Plexichat implements TOTP (Time-based One-Time Password) 2FA, compatible with Google Authenticator, Authy, and other TOTP apps. The authoritative sources are `src/core/auth/totp.py` (codes, backup codes, replay protection), `src/core/auth/managers/twofactor.py` (setup, challenge completion, disable), and `src/api/routes/auth/two_factor.py` (the HTTP surface). All routes below are relative to the configured API prefix, `/api/v1` by default.

## How 2FA works

The committed defaults come from the `authentication.totp` block in `src/config_defaults_authentication.py` and the fallbacks in `src/core/auth/totp.py`:

| Setting | Default | Effect |
| --- | --- | --- |
| `enabled` | `true` | TOTP verification is available. |
| `issuer` | `Plexichat` | Issuer label in the provisioning (`otpauth://`) URI. |
| `digits` | `6` | Code length expected from the authenticator app. |
| `interval` | `30` | Seconds per TOTP step. |
| `backup_code_count` | `10` | Codes issued when setup begins. |
| `backup_code_length` | `8` | Hex characters per backup code, before the dash. |
| `max_attempts` | `3` | Per-challenge code-guessing cap; set `authentication.totp.max_attempts` to override. |

Details worth knowing:

- Backup codes are generated as eight uppercase hex characters split into `XXXX-XXXX`. The server stores SHA-256 hashes, never the plaintext, and normalizes input by removing the dash and lowercasing before hashing. Entering a code with or without the dash, in either case, therefore works; each code is single-use.
- TOTP codes must be ASCII digits. Unicode digit look-alikes are rejected so every spelling that can verify shares one replay key.
- A successfully verified code is replay-protected for 90 seconds. The claim key is `(user, code, purpose, actor)`, so a code used for one operation cannot authorize another. On success the server also atomically claims the whole accepted TOTP window (`valid_window=1` accepts three adjacent steps), which prevents a different still-valid code from being used for a second privileged action. The claim is shared across workers through the shared cache or database when available, with a process-local fallback.
- The purposes used by the code are `setup_2fa` (confirming enrollment), `disable_2fa` (turning 2FA off), and `login` (completing a sign-in challenge).

## Set up 2FA

You must be signed in. Setup is a two-step confirm flow; 2FA is not active until you confirm.

1. **Start setup.** Go to **Settings > Security**, choose **Enable 2FA**, and confirm your account password. The API call is:

   ```http
   POST /api/v1/auth/2fa/enable
   Content-Type: application/json

   {"password": "your-current-password"}
   ```

   The server re-verifies your password without creating a new session and returns `secret` (the base32 TOTP secret), `qr_uri` (the `otpauth://` provisioning URI), and `backup_codes` (ten codes). The secret is encrypted at rest. A wrong password returns `401`, an already-enabled account returns `409`, a missing password returns `400`, and more than five requests in 60 seconds returns `429`.

2. **Add the account to your authenticator app.** Scan the QR code, or choose **Enter key** and paste the `secret`. The app will show a six-digit code that changes every 30 seconds.

3. **Confirm enrollment.** Submit the current six-digit code:

   ```http
   POST /api/v1/auth/2fa/confirm
   Content-Type: application/json

   {"code": "123456"}
   ```

   A code that is not exactly six characters returns `400`; an invalid code returns `401`. The route allows five requests per 60 seconds, and the server applies a separate per-user guessing limit (five attempts per 300 seconds) with the `setup_2fa` replay purpose; exceeding it returns `429`.

   On success the server marks 2FA enabled, revokes all other sessions, retires every device previously marked trusted, closes affected gateway connections, and rotates the confirming session's id with a fresh `HttpOnly` cookie. You sign in with 2FA from the next login onward.

4. **Save your backup codes.** Copy the ten codes returned in step 1 and store them in a password manager or a secure offline location. They are shown at setup time, and the server keeps only hashes, so they cannot be retrieved later.

## Sign in with 2FA

1. Sign in normally:

   ```http
   POST /api/v1/auth/login
   Content-Type: application/json

   {"username": "you", "password": "your-password"}
   ```

   When 2FA is enabled, the response has `status: "two_factor_required"`, a null `token`, `methods: ["totp", "backup_code"]`, and a single-use `challenge_token`.

2. Complete the challenge with either a current TOTP code or one backup code:

   ```http
   POST /api/v1/auth/2fa
   Content-Type: application/json

   {"challenge_token": "<token from login>", "code": "123456"}
   ```

Before accepting a code, the server checks that the token is a well-formed 2FA challenge whose secret matches the stored hash in constant time, that the challenge is unused and unexpired (300-second lifetime), that the IP and user-agent blind indexes recorded at mint time match the presented context (and fails closed when context is presented but no stored index exists), and that neither the shared per-user limit (five attempts per 300 seconds) nor the per-challenge attempt cap is exceeded. It then verifies a TOTP code with the `login` purpose or consumes one backup code atomically. The account's state is re-checked at completion time, so a challenge minted for a healthy account cannot be exchanged for a session after that account is locked or frozen.

Success creates a new session and sets the `HttpOnly` session cookie; `expires_in` mirrors the real session lifetime. The raw token is included in the response body only when the client explicitly opts in with `X-Plexichat-Token-Mode: bearer`.

Challenges are single-use. If a challenge with a correctly verified secret is presented again after it was consumed, the server treats that as credential compromise and revokes the whole derived session family for the account. An invalid secret never triggers this revocation, so a guessed value cannot be used as a logout primitive.

Passkey sign-in follows the same second step: when 2FA is enabled, WebAuthn verification returns a `two_factor_required` challenge that you complete at `POST /api/v1/auth/2fa`.

## Manage 2FA

### Check status

```http
GET /api/v1/auth/2fa/status
```

Returns `{"enabled": true|false, "backup_codes_remaining": <number>}`.

### Disable 2FA

Go to **Settings > Security**, choose **Disable 2FA**, and enter your password and a current code:

```http
POST /api/v1/auth/2fa/disable
Content-Type: application/json

{"password": "your-current-password", "code": "123456"}
```

This route also allows five requests per 60 seconds and uses the `disable_2fa` replay purpose plus the per-user guessing limit. On success the server clears the TOTP secret and backup-code hashes, sets 2FA to disabled, revokes all other sessions, rotates the current session's id with a fresh cookie, closes the revoked sessions' gateway connections, and records an audit entry and security alert. The write is guarded so a concurrent password change or re-enrollment cannot let a code for the old secret disable 2FA on the new credentials. Missing fields return `400`; wrong password or code returns `401`; an account without 2FA returns `400`; too many attempts returns `429`.

### Regenerate backup codes

The server-side helper `regenerate_backup_codes(user_id, password)` in `src/core/auth/twofa.py` requires that 2FA be enabled and that the password verify. It issues ten new codes, replaces the stored hashes, and invalidates the old set; a compare-and-set guard rejects the operation if the password or 2FA state changed between verification and the write. The committed end-user API does not expose a dedicated HTTP route for this operation. If all backup codes are spent, the supported recovery is to disable and re-enable 2FA (which issues a fresh set) or to contact your server administrator.

## Sessions and trusted devices

2FA and session management are separate concerns; use sessions to see where you are signed in.

- List sessions: `GET /api/v1/auth/sessions`. Each entry includes device id, IP address, user agent, creation and expiry times, last activity, and a flag for the current session.
- Revoke one session: `DELETE /api/v1/auth/sessions/{session_id}`.
- Revoke many: `POST /api/v1/auth/sessions/revoke-all` with `{"except_current": true}`; use `false` to revoke the current session too, in which case the server clears the cookie.

Session duration is controlled by `authentication.sessions`. Defaults are `expire_hours: 168` (7 days), `trusted_expire_hours: 720` (30 days), `extend_on_activity: true`, `extend_threshold_hours: 24`, `max_per_user: 10`, and `absolute_timeout_hours: 720`. Activity can extend `expires_at` within the threshold window (trusted devices use their own threshold), but no session may outlive the absolute ceiling. Setting `extend_threshold_hours` to `0` extends on every activity.

Trusted devices skip the 2FA prompt at sign-in. Trust is server-side: the server only trusts a fingerprint it has previously seen, and a client-supplied claim alone is never honored.

- List devices and their trusted status: `GET /api/v1/auth/devices`.
- Trust a known device: `POST /api/v1/auth/devices/trust` with `{"fingerprint": "..."}`. An unknown fingerprint returns `404`.
- Remove trust: `POST /api/v1/auth/devices/untrust` with `{"fingerprint": "..."}`.
- Forget a device entirely: `DELETE /api/v1/auth/devices/{device_id}`. This also revokes every session created from that device.

Enabling 2FA retires all previously trusted devices, so a remembered device cannot bypass the newly enabled second factor. Only mark devices trusted on hardware you control.

## Troubleshoot

- **Lost authenticator app.** Sign in with a backup code at the 2FA prompt, then disable and re-enable 2FA in **Settings > Security** and save the new codes.
- **Backup code rejected.** Enter it exactly as issued; the dash and case are ignored. Each code works once. If none remain, disable and re-enable 2FA or contact your administrator.
- **TOTP code rejected.** Wait for the next 30-second interval, make sure your device clock is synchronized automatically, and confirm you scanned the secret shown at setup. Too many failures will return `429`; wait for the window to reset.
- **Signed out unexpectedly.** A replayed 2FA challenge with a valid secret revokes the derived session family as a compromise response. Sign in again with your password and a fresh code; if this happens without you reusing a challenge, contact your administrator.
- **Locked out.** If you have neither the authenticator nor a backup code, contact your server administrator. They cannot recover the encrypted TOTP secret, but can apply your server's account-recovery policy.

## Security best practices

- Lock your phone and authenticator app with biometrics or a PIN.
- Never share QR codes or backup codes. Store backup codes in a password manager and keep a separate secure offline copy.
- Revoke a device's sessions immediately at **Settings > Sessions** if the device is lost or stolen.
- Avoid long session durations and trusted devices on shared or public computers.
- Treat a `two_factor_required` response as a challenge to complete, not as a successful login; submit the code to `POST /api/v1/auth/2fa` before using the session.

## Related documentation

- [Password guidance](./password-guidance.md)
- [Passkeys](./passkeys.md)
- [Security logout](./security-logout.md)
- [End-user getting started](./getting-started.md)
- [Authentication API](../api/authentication.md)
- [Security guide](../admin/security.md)
- [Configuration reference](../configuration.md)
