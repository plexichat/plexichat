# Password guidance

Your password is the main barrier between your Plexichat account and anyone who knows your username. This guide describes the rules the server enforces, how to check the rules on your own server, and what to do if you think your account has been compromised.

Server administrators can change the password policy. The defaults below are the ones a fresh Plexichat installation uses; the settings reported by your server are authoritative.

## Quick reference

| Setting | Server default |
| --- | --- |
| Minimum length | 12 characters |
| Maximum length | 128 characters (1024-character hard ceiling) |
| Uppercase letter (`A-Z`) | Required |
| Lowercase letter (`a-z`) | Required |
| Digit (`0-9`) | Required |
| Special character | Required |
| Common-password rejection | Enabled, 10,000-entry bundled list |

## Why this matters

Automated attacks do not guess one password at a time. Common approaches are:

- **Brute force** — trying many candidate strings.
- **Dictionary and leaked-password attacks** — trying words and credentials exposed in other breaches.
- **Credential stuffing** — replaying a password you used on another service.

Length is what makes these attacks expensive. A short password with symbols is easier to crack than a long one without them.

## How Plexichat protects stored passwords

- **Argon2id hashing.** The server stores a salted Argon2id hash, never the password itself. Cost parameters are configurable; the built-in defaults are a time cost of `3`, a memory cost of `65536` KiB, and parallelism of `2`.
- **Constant-time handling of unknown accounts.** When a username or reset email does not exist, the server verifies against a precomputed dummy hash so the response time does not reveal which accounts exist.
- **Failed-login controls.** The relevant server defaults are `max_failed_attempts: 5`, `failed_login_window_minutes: 15`, `lockout_min_distinct_ips: 2`, and `lockout_duration_minutes: 15`.
- **No account-state hints.** Locked, disabled, and unverified accounts return the same generic `Invalid credentials` response as a wrong password.
- **A bundled common-password list.** Known weak passwords are rejected at validation time, and the check fails closed: if the list cannot be read, the candidate password is rejected rather than accepted without the check.

## The enforced rules

`validate_password()` in `src/core/auth/passwords.py` returns a `PasswordValidation` object with `valid`, `score`, and `issues`.

**Length.** A password must be at least 12 characters and at most 128 characters by default. There is an absolute ceiling of 1024 characters that configuration cannot exceed.

**Character classes.** With default settings, the password must contain at least one uppercase letter, one lowercase letter, one digit, and one special character. The special characters accepted are those matched by:

```text
[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;'/`~]
```

Any one of these satisfies the requirement.

**Common passwords.** The bundled file `src/core/auth/data/common-passwords.txt` contains 10,000 entries. The comparison is case-insensitive and also normalizes Unicode compatibility characters (fullwidth letters and similar lookalikes) before matching, so a visual variant of a listed password does not pass.

**Score.** The `score` field runs from 0 to 5. Meeting the minimum length adds one point; each enabled character-class requirement that is met adds one; a length of at least 16 adds one; a length of at least 20 adds one. The total is capped at 5. If your server disables one of the character-class requirements, that requirement no longer contributes a point.

Typical messages in `issues` are:

- `Password must be at least 12 characters`
- `Password must be at most 128 characters`
- `Password must contain at least one uppercase letter`
- `Password must contain at least one lowercase letter`
- `Password must contain at least one digit`
- `Password must contain at least one special character`
- `Password is too common; choose a less predictable password`

The exact thresholds in these messages reflect your server's configuration.

## Check your server's rules

The public endpoint `GET /api/v1/auth/password-requirements` reports the active policy. Replace the host with your server's address:

```bash
curl -sS https://chat.example.com/api/v1/auth/password-requirements | python3 -m json.tool
```

A default server responds with:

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

The `age_gate_*`, `minimum_age`, and `docs_enabled` fields describe registration and documentation settings, not password strength.

## Choose a strong password

- **Prefer length.** A long passphrase beats a short string of random symbols. Aim for 16 characters or more; the validator rewards 16 and 20 characters.
- **Make it yours.** Pick unrelated words and arrange them in a way that is memorable to you but not a published example, song lyric, or quotation.
- **Never reuse it.** If another service is breached, a reused password gives an attacker your Plexichat account too.
- **Use a password manager.** A manager can generate unique random passwords, store them in an encrypted vault, and fill them in automatically. Plexichat does not endorse a particular one.
- **Do not share passwords.** If someone else needs access, ask your administrator about the right permissions instead.

## Change or reset your password

- Changing your password requires your current password. The server verifies it before accepting the new one, and the new password goes through the same validation.
- To reset a forgotten password, request a reset email, then follow the link and enter a new password. The request endpoint returns the same success response whether or not the email is registered, so it does not disclose account existence.
- A new password that fails validation is rejected with a weak-password error listing the `issues`.

At the HTTP level the reset flow is:

```bash
curl -sS -X POST https://chat.example.com/api/v1/auth/password-reset/request \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com"}'

curl -sS -X POST https://chat.example.com/api/v1/auth/password-reset/confirm \
  -H 'Content-Type: application/json' \
  -d '{"token":"<token from the email>","new_password":"<your new password>"}'
```

Changing or resetting your password clears your stored two-factor backup codes. Generate new codes afterwards, or you will lose that recovery method.

## Add a second factor

A strong password is only one layer. Plexichat supports TOTP authenticator apps with 6-digit codes on a 30-second interval, plus ten single-use backup codes in `XXXX-XXXX` format. See [Two-factor authentication](./two-factor-authentication.md). Passkeys are another option where the server has enabled them: [Passkeys](./passkeys.md).

## Review active sessions

If you want to see where you are signed in, use the session endpoints. Send them with your authenticated session cookie, or with `Authorization: Bearer <token>` when your client uses bearer mode:

```bash
TOKEN="<your access token>"

# List active sessions
curl -sS -H "Authorization: Bearer $TOKEN" \
  https://chat.example.com/api/v1/auth/sessions

# Revoke one session
curl -sS -X DELETE -H "Authorization: Bearer $TOKEN" \
  https://chat.example.com/api/v1/auth/sessions/<session_id>

# Revoke every session
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  https://chat.example.com/api/v1/auth/sessions/revoke-all
```

## If you suspect compromise

1. Change your Plexichat password now, and change it anywhere else you reused it.
2. List your sessions and revoke any you do not recognize.
3. Enable two-factor authentication if it is not already on, and regenerate backup codes after the password change.
4. Check recent messages, channels, and settings for changes you did not make.
5. Tell your server administrator so they can investigate.

If you were signed out for security reasons, see [Security logout](./security-logout.md).

## Related documentation

- [End-user documentation](./index.md)
- [Getting started](./getting-started.md)
- [Permissions](./permissions.md)
- [Server configuration](../configuration.md)
- [Authentication API reference](../api/authentication.md)
- [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [Have I Been Pwned](https://haveibeenpwned.com/) — check whether your email appeared in a breach. Never enter your Plexichat password on a third-party site.
