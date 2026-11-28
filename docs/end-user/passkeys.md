# Passkeys (WebAuthn/FIDO2)

A passkey is a cryptographic credential stored on your device. You unlock it with
biometrics, a device PIN, or a hardware security key, and the server verifies a
signature made with the matching public key. The private key never leaves your
device, so a passkey cannot be phished by a look-alike site: registration and
verification are bound to the server's WebAuthn relying-party ID and origin.

Plexichat implements WebAuthn/FIDO2 with the `webauthn` Python package. The
implementation lives in `src/core/auth/passkeys.py` (credential and challenge
handling) and `src/api/routes/auth/passkeys.py` (HTTP routes). If the `webauthn`
package is not installed, the server logs a warning at import time and every
passkey endpoint responds with `503` and the message `Passkey support not
available`.

A passkey is a *first factor*. If your account has TOTP two-factor authentication
enabled, you must still complete the second-factor challenge after a successful
passkey verification. A passkey does not remove your password unless you choose
to stop using it; keeping both is the safer option.

## How passkeys work

Registration:

1. The server creates a random challenge, stores it with a 300-second expiry, and
   returns WebAuthn creation options. Credentials you already registered are
   excluded from the options so a device cannot be enrolled twice.
2. Your authenticator creates a new key pair and returns the public key and a
   signed registration response. The private key stays on your device.
3. The server verifies the response against the expected challenge, relying-party
   ID and origin, then consumes the challenge and stores the public key. The
   device name defaults to `Unknown Device` when none is supplied.

Authentication:

1. The server creates a fresh challenge and returns WebAuthn request options.
2. Your authenticator signs the challenge and returns an assertion.
3. The server verifies the signature, relying-party ID, origin and signature
   counter, consumes the challenge, and updates `sign_count` and `last_used_at`
   on the credential.

Challenges are single-use. Reusing a challenge, or presenting one after it
expires, fails with `Invalid or expired challenge` / `Challenge expired`.

## Requirements

- A browser that supports WebAuthn. Recent versions of Chrome, Firefox, Safari
  and Edge are supported.
- A platform authenticator (Touch ID, Face ID, Windows Hello) or a roaming
  authenticator (a FIDO2 security key).
- The server must have the `webauthn` Python package installed and must be
  configured with a relying-party ID and origin that match the URL you use in
  the browser (see [Server configuration](#server-configuration)).

You can register several passkeys, one per device. Register at least two so
that losing one device does not lock you out.

## Server configuration

Administrators configure passkeys under `authentication.passkeys` in
`config.yaml`. The defaults are defined in `src/config_defaults_authentication.py`:

```yaml
authentication:
  passkeys:
    enabled: true
    rp_name: Plexichat
    rp_id: ${PASSKEY_RP_ID:-localhost}
    origin: ${PASSKEY_ORIGIN:-http://localhost}
    challenge_ttl_seconds: 300
    cleanup_interval_hours: 24
```

| Field | Default | Purpose |
|---|---|---|
| `enabled` | `true` | Whether passkeys are enabled. |
| `rp_name` | `Plexichat` | Relying-party name shown by authenticators. |
| `rp_id` | `localhost` (or `PASSKEY_RP_ID`) | Relying-party ID bound to the credential. |
| `origin` | `http://localhost` (or `PASSKEY_ORIGIN`) | Expected browser origin during verification. |
| `challenge_ttl_seconds` | `300` | Lifetime of a registration or authentication challenge. |
| `cleanup_interval_hours` | `24` | How often expired challenges are removed. |

**Behind a TLS-terminating proxy, set `rp_id` and `origin` explicitly.** For a
server reached at `https://example.com`, use:

```yaml
authentication:
  passkeys:
    rp_id: example.com
    origin: https://example.com
```

Equivalently, set the `PASSKEY_RP_ID` and `PASSKEY_ORIGIN` environment variables.
When the values do not match what the browser sees, verification fails closed:
the server rejects the response and the sign-in or registration cannot complete.
The default `http://localhost` origin is intended for local development only.

See the [authentication configuration reference](../deployment/configuration/config-authentication.md)
and the [main configuration reference](../configuration.md) for the surrounding
settings.

## Register a passkey

You must be signed in with a **user** token. Bot tokens are rejected on every
passkey management route: a bot token's `user_id` is its human owner, so allowing
it would let a leaked bot token enrol an attacker-controlled passkey.

1. Request registration options:

   ```bash
   curl -X POST https://chat.example.com/api/v1/auth/passkeys/options/register \
     -H 'Authorization: Bearer YOUR_USER_TOKEN' \
     -H 'Content-Type: application/json' \
     -d '{"device_name": "My laptop"}'
   ```

   The response contains `challenge_id` and `options` (WebAuthn
   `PublicKeyCredentialCreationOptions`). `device_name` is optional; omit it to
   store `Unknown Device`. This endpoint allows 5 requests per 60 seconds.

2. Pass `options` to the browser's `navigator.credentials.create()`:

   ```js
   const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
   const credential = await navigator.credentials.create({ publicKey });
   ```

3. Send the resulting credential back, together with the `challenge_id`:

   ```bash
   curl -X POST https://chat.example.com/api/v1/auth/passkeys/register \
     -H 'Authorization: Bearer YOUR_USER_TOKEN' \
     -H 'Content-Type: application/json' \
     -d '{"challenge_id": "CHALLENGE_ID", "credential": CREDENTIAL_JSON}'
   ```

   Replace `CREDENTIAL_JSON` with the browser credential object serialized via
   `credential.toJSON()`. The endpoint allows 3 requests per 60 seconds. A
   successful response includes the stored `id`, `credential_id`, `device_name`,
   `device_type`, `created_at`, `backed_up` and `revoked` values.

Complete the browser prompt promptly: the challenge expires after
`challenge_ttl_seconds` (default 300 seconds). If it expires, start the flow
again with a fresh options request.

## Sign in with a passkey

You do not need to be signed in.

1. Request authentication options:

   ```bash
   curl -X POST https://chat.example.com/api/v1/auth/passkeys/options/authenticate \
     -H 'Content-Type: application/json' \
     -d '{"username": "alice"}'
   ```

   `username` is optional. When present, the server lists that account's active
   passkeys in `allowCredentials`; when absent, the browser uses a discoverable
   credential. This endpoint allows 10 requests per 60 seconds.

   For an unknown username, or a known user with no passkeys, the server returns
   a single random dummy credential and performs the same database and encoding
   work as the known-user path. The response is always `200` with a challenge,
   never a `404`, so the endpoint does not reveal whether an account exists.
   This behavior is unconditional; there is no configuration switch to disable
   the dummy credential, because doing so would restore the enumeration oracle.

2. Pass `options` to `navigator.credentials.get()`:

   ```js
   const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
   const credential = await navigator.credentials.get({ publicKey });
   ```

3. Complete the assertion:

   ```bash
   curl -i -X POST https://chat.example.com/api/v1/auth/passkeys/authenticate \
     -H 'Content-Type: application/json' \
     -d '{"challenge_id": "CHALLENGE_ID", "credential": CREDENTIAL_JSON}' \
     -c cookies.txt
   ```

   The endpoint allows 5 requests per 60 seconds. On success the server creates
   a session and returns it to browsers in an `HttpOnly` cookie (saved to
   `cookies.txt` above). The raw token is echoed in the JSON body only for
   explicit non-browser clients that send `X-Plexichat-Token-Mode: bearer`.

   If TOTP two-factor authentication is enabled on the account, the response is
   instead `{"status": "two_factor_required", "challenge_token": "...",
   "methods": ["totp", "backup_code"], "expires_in": 300}` with no session.
   Complete the sign-in by posting the TOTP code or a backup code to
   `/api/v1/auth/2fa` with that `challenge_token`. See
   [Two-factor authentication](./two-factor-authentication.md).

## Manage your passkeys

All management routes require a user token and reject bot tokens.

List passkeys (30 requests per 60 seconds):

```bash
curl https://chat.example.com/api/v1/auth/passkeys \
  -H 'Authorization: Bearer YOUR_USER_TOKEN'
```

The response is an array. Revoked passkeys are filtered out, so `revoked` is
always `false` in listed entries. Each entry contains:

| Field | Meaning |
|---|---|
| `id` | Internal passkey ID used by rename and revoke. |
| `credential_id` | WebAuthn credential ID, base64url encoded. |
| `device_name` | Name you supplied, or `Unknown Device`. |
| `device_type` | `platform` or `cross-platform`, when the authenticator reported one. |
| `created_at` | Registration time in milliseconds since epoch. |
| `last_used_at` | Last successful authentication time, or `null`. |
| `backed_up` | Whether the authenticator reported the credential as backed up. |
| `revoked` | Always `false` for listed entries. |

Rename a passkey (20 requests per 60 seconds). The name must be 1–100
characters:

```bash
curl -X PATCH https://chat.example.com/api/v1/auth/passkeys/PASSKEY_ID \
  -H 'Authorization: Bearer YOUR_USER_TOKEN' \
  -H 'Content-Type: application/json' \
  -d '{"name": "My YubiKey"}'
```

Revoke a passkey (10 requests per 60 seconds):

```bash
curl -X DELETE https://chat.example.com/api/v1/auth/passkeys/PASSKEY_ID \
  -H 'Authorization: Bearer YOUR_USER_TOKEN'
```

Rename and revoke return `404` when the passkey does not exist, belongs to
another account, or (for revoke) is already revoked. Revocation is a soft delete:
the row is marked `revoked = 1` and can no longer authenticate. Because a
passkey is a first-factor credential, revoking it also revokes **all** sessions
for your account, so you must sign in again on every device. When the last
passkey is revoked, `passkey_enabled` is cleared on the account.

If you lose a device, sign in on another device or with your password and revoke
the lost device's passkey immediately.

## Security behavior

- Challenges are random, single-use, and expire after `challenge_ttl_seconds`.
  They are consumed only after verification succeeds, and consumption is an
  atomic conditional update, so a challenge cannot be replayed under concurrent
  requests.
- Verification checks the expected challenge, `rp_id` and `origin`. Keep the
  configuration aligned with the public URL; mismatches reject the response.
- The authenticator's sign counter is verified and updated on each successful
  authentication, which helps detect cloned credentials.
- Each route has its own rate limit (5, 3, 10, 5, 30, 20 and 10 requests per
  60 seconds as shown above). If the rate-limiting package is missing while
  fail-closed mode is required, the server refuses to start rather than serve
  unlimited passkey routes. See [Rate limits](../rate-limits.md) and
  [Error responses](../errors.md).
- Revoking a passkey invalidates existing sessions and the token-verification
  cache, so a credential obtained from a lost device cannot keep being used.

## Troubleshooting

**`503 Passkey support not available`** — the `webauthn` Python package is not
installed on the server. Install it and restart.

**Registration or authentication fails with a verification error** — check
`authentication.passkeys.rp_id` and `origin` (or `PASSKEY_RP_ID` /
`PASSKEY_ORIGIN`) against the exact URL in your browser. A TLS-terminating proxy
usually requires explicit values.

**`Challenge expired` / `Invalid or expired challenge`** — you took too long,
reused a challenge, or retried a completed flow. Start again from the options
endpoint.

**`401` on a management route** — sign in with a user token. Bot tokens are
rejected on passkey options/register, register, list, rename and revoke.

**`404` on rename or revoke** — the passkey ID is wrong, belongs to another
user, or was already revoked. List your passkeys to get current IDs.

**Locked out** — if you lose all passkeys and cannot use your password, use
password reset (if email is configured) or contact your server administrator.
See [Password guidance](./password-guidance.md) and
[End-user getting started](./getting-started.md).

## Related documentation

- [Password guidance](./password-guidance.md)
- [Two-factor authentication](./two-factor-authentication.md)
- [Authentication API](../api/authentication.md)
- [End-user getting started](./getting-started.md)
- [Authentication configuration](../deployment/configuration/config-authentication.md)
- [Rate limits](../rate-limits.md)
- [Error responses](../errors.md)
