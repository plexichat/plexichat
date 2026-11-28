# Password guidance

Your password is the first line of defense for your Plexichat account. This guide describes the password policy Plexichat enforces, how credentials are stored and verified, and how to choose, change, and recover a password safely.

Server administrators can change the policy for their installation. The validation error your server returns is always authoritative over the defaults documented here.

## 1. What passwords defend against

Attackers do not guess passwords one at a time. Automated tooling tries large volumes of candidates:

- **Brute force** — systematically trying many combinations.
- **Dictionary attacks** — trying common words and previously leaked passwords.
- **Credential stuffing** — replaying username/password pairs leaked from other services.
- **Unicode lookalikes** — substituting fullwidth letters, ligatures, or the Kelvin sign for ASCII characters to evade a naive blacklist.

Long, unique passwords make each of these impractical. Plexichat's policy and storage design are built around that fact.

## 2. How Plexichat protects passwords

### Peppered Argon2id hashing

Plexichat never stores a plaintext password. `src/utils/encryption/core/password.py` hashes credentials with **peppered Argon2id**: the password is pre-hashed with a server-side pepper, then passed to Argon2id. The stored value is an envelope of the form:

```text
$plexichat$pepper-v1$pid=<pepper-id>$<argon2id-phc>
```

Verification accepts only this envelope format; legacy or unpeppered hashes are not accepted under any configuration. On a successful login, a hash pinned to an old pepper or outdated Argon2 parameters is transparently upgraded (`needs_rehash`).

Argon2id is deliberately memory-hard, which raises the cost of offline cracking if a database is stolen. The pepper means a stolen database alone is not enough to verify guesses.

### Timing equalization

When a username does not exist, or a credential check fails early, the server still runs a hash verification against a dummy hash (`_dummy_hash_for_timing()` in the hashing mixin and `_dummy_password_hash` in the password manager). This keeps the response time close to the real-account path so an attacker cannot enumerate users by timing.

### Rate limiting and lockout

Failed logins are throttled per user and per IP. The committed defaults in `src/config_defaults_authentication.py` are:

| Setting | Default | Effect |
| --- | --- | --- |
| `max_failed_attempts` | `5` | Failures allowed inside the window before lockout |
| `failed_login_window_minutes` | `15` | Window used to count failures |
| `lockout_duration_minutes` | `15` | How long a locked account stays locked |
| `lockout_min_distinct_ips` | `2` | Distinct source IPs required before an account-wide lockout |

A single attacker hammering from one address is therefore governed primarily by per-IP throttling; account-wide lockout requires failures from at least two distinct IPs, which reduces the chance that one hostile client can lock out a legitimate user. See [Rate limits](../rate-limits.md) for the broader throttling model.

### Breach-list screening, fail closed

Before composition checks, `validate_password()` compares the candidate against a bundled list of **10,000** common and breached passwords at `src/core/auth/data/common-passwords.txt`. Both the list entries and the candidate are reduced to NFKC + casefold forms, so a lookalike such as `Pａssword123!` is recognized as the same password as `Password123!`.

The check is enabled by default (`reject_common_passwords` defaults to `True`) and is deliberately **fail closed**: if the list cannot be read, validation rejects the candidate rather than silently skipping the control.

## 3. Password policy

`src/core/auth/passwords.py` exposes `validate_password()` and `get_password_config()`. Policy comes from the `authentication.password` section of the server configuration. The built-in defaults are:

| Rule | Default |
| --- | --- |
| Minimum length | 12 characters |
| Maximum length | 128 characters |
| Uppercase letter | Required (`A-Z`) |
| Lowercase letter | Required (`a-z`) |
| Digit | Required (`0-9`) |
| Special character | Required (see below) |
| Common/breached password | Rejected |

The accepted special characters are exactly those matched by the validator's regular expression:

```text
! @ # $ % ^ & * ( ) , . ? " : { } | < > _ - + = [ ] \ ; ' / ` ~
```

There is also a hard ceiling of **1024 characters** (`_ABSOLUTE_MAX_PASSWORD_LENGTH`) that applies regardless of configuration, and which matches the request-schema cap. Every credential-setting path — registration, change, and reset — validates before hashing, so a misconfigured or very large `max_length` can never hand an unbounded string to the hasher.

### Strength score

`validate_password()` returns a `PasswordValidation` with `valid`, `score`, and `issues`. The score starts at 0 and gains:

- +1 for meeting the minimum length
- +1 for each of uppercase, lowercase, digit, and special character (up to +4)
- +1 for a length of at least 16
- +1 for a length of at least 20

The result is capped at **5**. The score is guidance; a password is accepted only when `valid` is `True`, which requires zero issues.

### Messages you may see

The validator produces precise issues, for example:

```text
Password must be at least 12 characters
Password must be at most 128 characters
Password must contain at least one uppercase letter
Password must contain at least one lowercase letter
Password must contain at least one digit
Password must contain at least one special character
Password is too common; choose a less predictable password
Password strength policy is temporarily unavailable; please try again later (...)
```

The last message means the server could not read its breach list and rejected the password as a safety measure; retry later or contact your administrator.

### What the policy does *not* check

- It does not compare the password against your username or email address.
- It does not detect arbitrary mutations of a common password (for example adding a digit or swapping a symbol). Unicode confusables are normalized, but substitution/correlation heuristics are not applied.

Choose a password that is unique and not derived from any published example on your own.

### Check a candidate locally

From the repository root, with the backend environment active:

```bash
python -c 'from src.core.auth.passwords import validate_password; r = validate_password("Corr3ct-Horse-Battery!"); print(r.valid, r.score, r.issues)'
```

The first value is `valid`, the second is the 0–5 score, and the third is the list of issues. Remember that your server's configuration may be stricter than these defaults.

## 4. Choosing a strong password

**Use length.** Length matters more than complexity. A longer password or passphrase is harder to crack than a short, intricate one — Plexichat awards extra score points at 16 and 20 characters for exactly this reason.

**Use a passphrase.** A sequence of unrelated words you choose yourself is easier to remember and, when long enough, harder to guess. Do not reuse published examples such as `correct-horse-battery-staple`, song lyrics, or famous quotes; generate your own words.

**Do not reuse or share.** A reused password means one unrelated breach compromises your Plexichat account. Use a unique password for every service, and never share a password directly — use a password manager's secure sharing feature if you must grant access.

**Use a password manager.** A manager can generate random passwords, keep them in an encrypted vault, and autofill them. Plexichat does not endorse a particular product; choose one that meets your security needs.

## 5. Changing and resetting a password

These are the operations exposed by `src/core/auth/managers/password.py` and `src/core/auth/passwords.py`:

- `change_password(user_id, old_password, new_password)` — requires the current password. The old password is verified before the new one is accepted, and the new one must pass `validate_password()`; otherwise `WeakPasswordError` is raised (defined in `src/core/auth/exceptions.py`).
- `verify_user_password(user_id, password)` — re-confirms your password for a sensitive action (for example a password or email change, or 2FA setup) without creating a session.
- `request_password_reset(email)` — sends a reset email when email is configured.
- `reset_password(token, new_password)` — completes a reset using the token from the email. The new password is validated with the same policy as a change.

Changing or resetting a password clears stored 2FA backup-code hashes, so generate new backup codes afterwards if you use two-factor authentication.

For server-generated credentials — such as OAuth auto-link registration — `generate_policy_compliant_password(token_bytes=32)` produces a CSPRNG password with one guaranteed character from every required character class. This keeps full entropy while ensuring the generated value passes the policy deterministically.

## 6. Two-factor authentication

A strong password protects against offline guessing; two-factor authentication (2FA) protects against a password that is already stolen. See [Two-factor authentication](./two-factor-authentication.md) for setup steps.

Committed defaults in `src/config_defaults_authentication.py` and `src/core/auth/totp.py`:

- Authenticator apps use **6-digit TOTP codes** with a **30-second** interval.
- You receive **10 backup codes** in `XXXX-XXXX` format (8 hexadecimal characters, dashed in the middle). Treat each as a single-use password.
- Used TOTP codes are tracked in a replay-prevention cache so a code cannot be submitted twice within its validity window.

Backup codes are randomly generated and stored as SHA-256 digests; unlike passwords, they are high-entropy tokens, so Argon2id is not used for them.

Passkeys are also supported as an alternative to a typed password; see [Passkeys](./passkeys.md).

## 7. If you suspect compromise

1. Change your Plexichat password immediately, and change it anywhere else you reused it.
2. Review active sessions with `GET /api/v1/auth/sessions` and revoke unknown ones with `DELETE /api/v1/auth/sessions/{session_id}` or `POST /api/v1/auth/sessions/revoke-all`. These routes are implemented in `src/api/routes/auth/sessions.py`; see the [authentication API](../api/authentication.md).
3. Enable 2FA if it is not already enabled, and regenerate backup codes.
4. Review recent messages, connections, and settings for unauthorized changes.
5. Report suspicious activity to your server administrator.

You can also check whether your email address appears in a known breach at [Have I Been Pwned](https://haveibeenpwned.com/). Never enter your Plexichat password on a third-party site. Many password managers provide the same breach alerting internally.

## 8. Related documentation

- [Configuration](../configuration.md) — server-side policy settings.
- [Rate limits](../rate-limits.md) — request and login throttling.
- [Security logout](./security-logout.md) — ending sessions everywhere.
- [NIST SP 800-63B: Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CISA: Use Strong Passwords](https://www.cisa.gov/secure-our-world/use-strong-passwords)

*Reflects Plexichat defaults in the committed configuration and password modules.*
