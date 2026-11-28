# Password guidance

Your password is the first factor protecting your Plexichat account. Plexichat validates every new password against the server's policy before storing it, and stores only a peppered Argon2id hash — never the password itself.

The policy is set by your server administrator. The defaults below come from the committed configuration (`src/config_defaults_authentication.py`) and validator (`src/core/auth/passwords.py`); your server may differ. To see the policy actually in force, ask the server (the default API prefix is `/api/v1`):

```sh
curl -sS https://chat.example.com/api/v1/auth/password-requirements
```

Example response with default settings:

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
  "docs_enabled": true
}
```

`age_gate_enabled`, `age_verification_type`, `minimum_age`, and `docs_enabled` describe sign-up/account settings and the documentation server, not password strength rules.

## Requirements enforced on every password

Registration, password change, and password reset all call `validate_password()` in `src/core/auth/passwords.py`. With default settings:

| Rule | Default |
| --- | --- |
| Minimum length | 12 characters |
| Maximum length | 128 characters |
| Uppercase letter | Required (`[A-Z]`) |
| Lowercase letter | Required (`[a-z]`) |
| Digit | Required (`\d`) |
| Special character | Required |
| Known common/breached password | Rejected |

Details worth knowing:

- There is an absolute ceiling of 1024 characters (`_ABSOLUTE_MAX_PASSWORD_LENGTH`), matching the API request-schema cap. An operator-configured larger `max_length` cannot bypass it.
- The accepted "special" characters are exactly those in the validator's regex: ``!@#$%^&*(),.?":{}|<>_-+=[]\;'/`~``.
- The common-password check is on by default (the code defaults `reject_common_passwords` to true; an operator may set `authentication.password.reject_common_passwords: false`). The bundled list at `src/core/auth/data/common-passwords.txt` has 10,000 entries. List entries and your candidate are compared in both `casefold()` and NFKC+casefold forms, so lookalikes such as `Pａssword123!` match the ASCII entry. If the list cannot be read, validation fails closed with a "temporarily unavailable" message rather than silently dropping the check.
- Plexichat does not check whether the password contains your username or email address, and does not reject simple variations beyond the normalized exact-match list check.

Common rejection messages are:

```text
Password must be at least 12 characters
Password must be at most 128 characters
Password must contain at least one uppercase letter
Password is too common; choose a less predictable password
```

The validator also returns a `score` from 0 to 5: one point for meeting the minimum length, one for each of uppercase/lowercase/digit/special, one for length 16 or more, and one for length 20 or more, capped at 5. The score is informational — acceptance is decided by the `valid` flag and the `issues` list, not by the score.

## How Plexichat protects passwords

- **Peppered Argon2id hashes.** `hash_password()` pre-hashes the password with HMAC-SHA256 using the server pepper and stores a versioned envelope of the form `$plexichat$pepper-v1$pid=<id>$<argon2id-phc>`. Peppering is mandatory and verification rejects hashes outside this format.
- **Timing equalization.** When a username is unknown, or a supplied password is empty, the server verifies against a precomputed dummy hash so the response time does not reveal whether the account exists.
- **Failed-login throttling and lockout.** Defaults under `authentication.security`: a user/IP pair is throttled after twice `max_failed_attempts` (5) failures within `failed_login_window_minutes` (15). Account lockout additionally requires failures from at least `lockout_min_distinct_ips` (2) distinct IPs in that window, and lasts `lockout_duration_minutes` (15). These values are server configuration and may differ.
- **Backup codes rotate with the password.** `change_password()` writes the new hash and clears stored 2FA backup-code digests in the same conditional database update. Two-factor authentication stays enabled, but fresh backup codes must be generated after the change.

## Choosing a strong password

- **Favor length.** A longer password or passphrase is harder to crack than a short, complex one. Lengths of 16 and 20 characters earn extra score points.
- **Use a passphrase you make up yourself.** Combine unrelated words. Do not use published examples such as `correct-horse-battery-staple`, song lyrics, or quotations.
- **Avoid predictable patterns.** `Password123!` and similar constructs are exactly what common-password lists contain.
- **Never reuse a password.** One breach otherwise compromises every service that shares it.
- **Use a password manager.** It can generate random, unique passwords and store them in an encrypted vault. Plexichat does not endorse a particular manager.

## Setting or changing your password

At registration (`POST /api/v1/auth/register`), a weak password is rejected with `WeakPasswordError` carrying the validator's issues. The authenticated core call for an existing account is `change_password(user_id, old_password, new_password)`: it verifies the current password before applying the new one and rejects weak replacements the same way.

Self-service reset works when email is configured on the server:

```sh
curl -sS -X POST https://chat.example.com/api/v1/auth/password-reset/request \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com"}'

curl -sS -X POST https://chat.example.com/api/v1/auth/password-reset/confirm \
  -H 'Content-Type: application/json' \
  -d '{"token":"<token-from-email>","new_password":"<a-strong-unique-password>"}'
```

Both return `{"success": true, "message": null}` on success. The request endpoint deliberately responds the same way for unknown addresses and when email is not configured, so it cannot be used to enumerate accounts. On confirmation, an invalid or expired token returns `401`, and a password that fails the policy returns `400`. New passwords are capped at 1024 characters by the request schema.

## If you suspect your password is compromised

1. Change your Plexichat password immediately, and change it everywhere else you reused it.
2. Review and revoke active sessions:

   ```sh
   curl -sS -H 'Authorization: Bearer <token>' \
     https://chat.example.com/api/v1/auth/sessions
   curl -sS -X DELETE -H 'Authorization: Bearer <token>' \
     https://chat.example.com/api/v1/auth/sessions/<session_id>
   curl -sS -X POST -H 'Authorization: Bearer <token>' \
     -H 'Content-Type: application/json' \
     -d '{"except_current":true}' \
     https://chat.example.com/api/v1/auth/sessions/revoke-all
   ```

   The `except_current` option keeps the session used for the request alive.
3. Enable two-factor authentication if it is not already on. TOTP authenticator apps produce 6-digit codes on a 30-second interval; backup codes are issued in `XXXX-XXXX` format.
4. Review recent messages, connections, and settings for changes you did not make.
5. Report suspicious activity to your server administrator.

## Related documentation

- [Two-factor authentication](./two-factor-authentication.md)
- [Passkeys](./passkeys.md)
- [Get started](./getting-started.md)
- [End-user documentation](./index.md)
- [Security logout](./security-logout.md)
- [Access blocked](./access-blocked.md)
- [Configuration](../configuration.md)
- [Default configuration](../default-config.md)
- [Authentication API](../api/authentication.md)
