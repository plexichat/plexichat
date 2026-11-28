# Security guide

This document describes Plexichat's implemented security behaviour and the
configuration and operating practices that protect a deployment. Every default
quoted below comes from the committed configuration source of truth,
`src/config_defaults.py` (with the authentication block in
`src/config_defaults_authentication.py`); every enforcement detail is taken from
the module named alongside it. Where a setting is shown, the key and default are
the ones the server actually reads — older names such as
`authentication.sessions.session_lifetime_seconds`, `require_2fa`, or
`allow_origins` do not exist and are silently ignored.

> Scope: this page covers the server. For the web client and admin panel
> incident procedures see [Security logout](end-user/security-logout.md) and
> [Access blocked](end-user/access-blocked.md).

## 1. Production checklist

A minimal hardened configuration looks like this. All values are the safe
defaults except where a production override is required.

```yaml
application:
  environment: production

api:
  debug: false                 # default is true — turn it off in production
  trusted_proxies: ["10.0.0.0/8"]   # set when behind a reverse proxy
  trust_x_forwarded_for: true       # only with trusted_proxies configured
  cors_origins: ["https://chat.example.com"]  # explicit list; never "*"
  cors_allow_credentials: true

authentication:
  sessions:
    expire_hours: 168
    max_per_user: 10
    extend_on_activity: true
    extend_threshold_hours: 24
    trusted_expire_hours: 720
  security:
    max_failed_attempts: 5
    lockout_duration_minutes: 15
    lockout_min_distinct_ips: 2
    token_cache_ttl: 30
    token_verify_rate_limit: 100
    token_binding: false     # true only on controlled networks
    session_cookie_secure: true
  password:
    min_length: 12
    max_length: 128
    require_uppercase: true
    require_lowercase: true
    require_digit: true
    require_special: true
  encryption:
    require_secure_source: true
  totp:
    issuer: "Plexichat"
    digits: 6
    interval: 30

admin_ui:
  enabled: true
  path: "/admin"
  require_otp: true
  host_restriction:
    enabled: true
    allowed_hosts: ["127.0.0.1", "::1", "10.0.0.100"]  # your admin workstation
  rate_limit:
    max_attempts: 5
    window_seconds: 300
    lockout_seconds: 900

rate_limiting:
  enabled: true
  admin_bypass: true
  internal_bypass: true

messaging:
  encrypt_messages: true
  encrypt_attachments: true

media:
  encrypt_at_rest: true
  signing_key: "REPLACE_WITH_A_RANDOM_64_CHAR_HEX_VALUE"
  signing_expiry: 3600

tls:
  enabled: false              # terminate TLS at the proxy, or set true

encryption:
  argon2:
    time_cost: 3
    memory_cost: 65536
    parallelism: 2
    hash_length: 32
    salt_length: 16
  key_rotation_days: 180

selftest:
  enabled: false
```

Verify at minimum:

* `api.debug: false`, explicit `api.cors_origins`, configured
  `api.trusted_proxies`.
* TLS terminated at a trusted reverse proxy or `tls.enabled: true` with
  operator-managed certificates. See [Transport security](#7-transport-security-tls).
* All four `authentication.password.*` complexity flags enabled.
* `admin_ui.require_otp: true` and a narrow `admin_ui.host_restriction.allowed_hosts`.
* `authentication.encryption.require_secure_source: true` and KEKs from a
  secure source. See [Encryption at rest](#8-encryption-at-rest).
* `media.signing_key` replaced with a random value.

## 2. Authentication

### 2.1 Credential types

| Credential | Presentation | Used for |
| --- | --- | --- |
| User session token | `Authorization: Bearer <token>` | REST and WebSocket client sessions |
| Bot token | `Authorization: Bot <token>` | Bot accounts; permissions delegated by the human owner |
| Gateway ticket | `wst.<id>.<secret>` | One-time WebSocket handshake credential |
| Admin access token | `X-API-Access-Token: <token>` | Optional closed-deployment gate |

The three in-process token types are parsed in
`src/core/auth/tokens.py` and dispatched by
`LifecycleMixin._verify_token` in
`src/core/auth/managers/session/lifecycle.py`. The admin access-token header is
read in `src/api/middleware/authentication.py`. See
[API authentication](api/authentication.md) and
[Access tokens](deployment/configuration/config-api.md).

An internal-service header, `X-Plexichat-Internal-Secret`, is compared with
`hmac.compare_digest` in `src/api/__init__.py` and is used only to mark
self-test/internal traffic. It is never a substitute for a user credential.

Example authenticated call:

```bash
TOKEN="<session token from login>"
curl -sS -H "Authorization: Bearer $TOKEN" \
  https://chat.example.com/api/v1/users/@me
```

### 2.2 Session lifecycle

`authentication.sessions` defaults (`src/config_defaults_authentication.py`):

```yaml
sessions:
  token_bytes: 32
  expire_hours: 168              # 7 days
  max_per_user: 10
  extend_on_activity: true
  extend_threshold_hours: 24
  trusted_expire_hours: 720       # opt-in, per trusted device
  trusted_extend_threshold_hours: 168
```

How it works, from `src/core/auth/managers/session/lifecycle.py`:

* Only a hash of the token secret is stored in `auth_sessions.token_hash`;
  verification uses `verify_token_hash`, never a plaintext comparison.
* `expire_hours` sets the lifetime. A session on a device whose `auth_devices`
  row is marked `trusted` uses `trusted_expire_hours` instead; trust is looked
  up server-side by the session's device id, never from a client fingerprint.
* `max_per_user` is enforced *after* the new row is inserted with a single
  guarded `UPDATE`, so concurrent logins converge on the cap. Excess sessions
  are chosen by oldest `last_activity`, evicted, and their WebSocket gateway
  connections are closed.
* On activity, `last_activity` is refreshed. When `extend_on_activity` is true
  and the remaining lifetime is within `extend_threshold_hours`, the expiry is
  re-armed to the full duration (trusted devices use their own threshold and
  duration).
* Verified verdicts are cached for 10 seconds under a **hash** of the token
  (`safe_token_cache_key`), never the raw token. The cache is skipped entirely
  when `token_binding` or `token_verify_rate_limit` is enabled, so those
  controls cannot be bypassed by a cached verdict. WS tickets are never cached.
* Revocation (`logout`, `revoke_session`, password/email change, account lock,
  2FA transitions, eviction) invalidates the `token_verify:*` namespace and
  closes matching gateway sockets.
* WebSocket gateway tickets (`wst.…`) are single-use, bound to the issuing
  session, expire after 60 seconds, and are consumed atomically. See
  [WebSocket connection](websocket/connection.md).

`token_bytes: 32` gives 256 bits of entropy. Keep it at or above 16; values
above 32 add no practical strength.

### 2.3 Passwords and hashing

Password policy defaults: minimum 12, maximum 128, and all four complexity
requirements enabled. The server also applies a server-side pepper:
`encryption.password_pepper` is enabled by default with `current_id: v1`, and
the pepper lives in the KEK-encrypted system keyring, so operators do not have
to provision it. Old pepper ids remain verifiable after rotation and stale
hashes are transparently rehashed on a successful login.

Password hashing parameters come from `encryption.argon2`: `time_cost: 3`,
`memory_cost: 65536` (64 MiB), `parallelism: 2`, `hash_length: 32`,
`salt_length: 16`. Do not reduce `memory_cost` or `time_cost` to speed up login;
scale `parallelism` or add caching instead. For key derivation that crosses a
trust boundary, `src/core/security/kdf.py` bounds PBKDF2 to 100,000–2,000,000
iterations, 16–64 byte salts and 16–128 byte outputs, and audits only the
parameters — never the password, salt or derived key. See
[Password guidance](end-user/password-guidance.md).

### 2.4 Lockout and verification abuse

`authentication.security` defaults:

```yaml
security:
  max_failed_attempts: 5
  lockout_duration_minutes: 15
  lockout_min_distinct_ips: 2
  failed_login_window_minutes: 15
  token_cache_ttl: 30
  token_verify_rate_limit: 100
  token_binding: false
  session_cookie_secure: true
```

* `lockout_min_distinct_ips: 2` prevents one host from locking out a known
  username: failures must come from at least two distinct IPs in the window.
* `token_verify_rate_limit: 100` applies a per-IP, 60-second budget to token
  verification (`check_rate_limit` in
  `src/core/auth/managers/session/lifecycle.py`).
* `token_binding: true` binds a session to the client IP **and** User-Agent via
  blind indexes compared with `hmac.compare_digest`. Binding is mandatory when
  enabled: a session with missing or corrupt binding material is rejected,
  not allowed through. Expect mobile/VPN users to break; enable only on
  controlled networks.
* `session_cookie_secure: true` marks session cookies Secure.

Bootstrap administrator credentials are handled separately; see
[Admin security](admin/security.md) for the capture-and-rotate lifecycle.

### 2.5 Second factor and passkeys

`authentication.totp` defaults: `issuer: "Plexichat"`, `digits: 6`,
`interval: 30`, `backup_code_count: 10`, `backup_code_length: 8`. Require 2FA
for every admin account; the key is `require_otp` (in `admin_ui`), not
`require_2fa`. Regular users can be encouraged through UI prompts. See
[Two-factor authentication](end-user/two-factor-authentication.md).

Passkeys are enabled by default (`authentication.passkeys.enabled: true`) with
a 300-second challenge TTL and configurable `rp_id`/`origin`. See
[Passkeys](end-user/passkeys.md).

## 3. Authorization and scopes

### 3.1 Admin RBAC

The admin panel uses role-based access control (`src/core/admin/permissions.py`,
enabled by `admin_ui.rbac.enabled: true`, `default_role: super_admin`).

* `PERMISSION_SCOPES` is the closed vocabulary of admin scopes (for example
  `users.read`, `users.force_purge`, `servers.delete`, `config.security`,
  `admin.security.tokens`, `admin.audit.read`). Wildcards (`*` and `scope.*`)
  are reserved for seeded system roles.
* `DELEGABLE_PERMISSIONS` deliberately excludes wildcards;
  `validate_delegable_permissions` rejects wildcard keys, unknown scopes,
  non-string keys and non-boolean values in role create/update payloads.
* Only an explicit JSON `true` grants a scope — `"false"`, `1` and `[]` fail
  closed. A malformed role payload grants nothing.
* Destructive actions (`users.force_purge`, `users.delete`, `servers.delete`,
  `config.security`, `admin.roles`, migrations, bulk reindex/force-delete) are
  in `APPROVAL_REQUIRED_ACTIONS`; operators may extend but never shrink that
  set through `admin_ui.approval_workflows.require_approval_for`.
* Admin sessions are separate from user sessions: `admin_ui.require_otp: true`
  requires a one-time password in addition to the session, with a 480-minute
  timeout and at most 3 concurrent sessions by default. `admin_ui.audit`
  logs sensitive actions to both file and database.

See [Admin RBAC](admin/rbac.md), [Admin security](admin/security.md) and
[Audit logging](admin/audit-logging.md). A worked deployment is in
[Hardened deployment](deployment/hardened.md).

### 3.2 OAuth and application scopes

`src/core/applications/oauth/scopes.py` defines the scope model:

```yaml
oauth:
  pkce_enabled: true
  pkce:
    verifier_length: 64
    min_verifier_length: 43
    max_verifier_length: 128
  state_ttl_seconds: 600
  state_token_bytes: 32
  nonce_token_bytes: 32
  cleanup_on_verify: true
  max_states_per_ip: 10
  state_cookie_required: true
```

* Valid scopes are the fixed `VALID_SCOPES` set (`identify`, `email`, `guilds`,
  `guilds.join`, `guilds.members.read`, `bot`, `applications.commands`,
  `applications.commands.update`, `messages.read`, `webhook.incoming`).
  `guilds.members.read` and `messages.read` are the privileged scopes.
* A request may carry at most 20 scopes; each must match
  `^[a-z][a-z0-9._-]{0,63}$`. An application's granted ceiling
  (`allowed_scopes`) is validated the same way and enforced as a subset of the
  requested scopes.
* PKCE stays on by default. OAuth state is single-use, IP-capped,
  browser-bound with an `HttpOnly` cookie when `state_cookie_required: true`,
  and expires in 600 seconds. Redirect URIs use an exact-match allow-list.

`oauth.google/github/microsoft.client_id` and `client_secret` are empty by
default; never commit real secrets. See [OAuth scopes](oauth-scopes.md) and
[OAuth integration](client-development/oauth-integration.md).

### 3.3 Permanent API access-token IP scopes

Admin-created access tokens have `scope_mode: none|monitor|enforce`
(`src/api/schemas/admin/access_tokens.py`). In `enforce` mode the token is
restricted to configured `ip`/`cidr` scopes; usage, denials and last-used
IP/path are recorded. Rotation requires the acting admin's current password
(step-up re-authentication via `confirm_password`).

## 4. Secret handling and redaction

Plexichat treats token comparison, transient secret bytes and log output as
separate problems, each with one shared implementation:

* **Constant-time comparison.** `src/core/security/secrets.py` exposes
  `constant_time_compare` (UTF-8 encoded for `hmac.compare_digest`),
  `sign_token`/`verify_token` (HMAC-SHA256, fixed-length hex, constant-time)
  and `generate_token_key`. Token keys outside 16–256 bytes are refused.
* **Scrubbing.** `SecretBuffer` holds secret material in a mutable `bytearray`,
  zeroes it on `clear()` and on context exit, and raises if used after
  scrubbing. Immutable `str`/`bytes` cannot be reliably erased;
  `scrub_secret` returns `False` for them rather than pretending to erase.
* **Audit/log fields.** `src/core/security/audit.py` bounds every audit field
  (at most 50 fields, 512 characters each), strips control characters, and
  redacts secret-bearing keys (`password`, `token`, `client_secret`,
  `bypass_secret`, `session_id`, …) plus Bearer/Basic/key=value patterns to
  `[REDACTED]`.
* **Free-form redaction.** `src/core/telemetry/scrubbing.py` recursively walks
  log/audit/export data (bounded to 12 levels, 4,096 items, 64 KiB), replacing
  sensitive keys and secret-looking substrings — JWTs, PEM private keys,
  `Bearer`/`Basic` values, provider key prefixes — with `[REDACTED]`. It also
  neutralises ANSI escapes and control characters so a forged log line cannot
  repaint a terminal.
* **URL redaction.** Webhook delivery strips userinfo and query strings before
  logging an endpoint (`redact_url` in `src/core/webhooks/url_safety.py`).
* **Config secrets.** Use environment interpolation (`${VAR}` / `${VAR:-}`)
  for database credentials, OAuth secrets, S3 keys and KEKs; see
  [Configuration overview](configuration.md). Never commit secret material or
  paste it into documentation.

To generate a KEK-like random value:

```bash
openssl rand -hex 32
```

## 5. Rate limiting and abuse protection

`src/config_defaults.py` is the single source of truth for documented defaults;
`src/core/ratelimit/config.py` mirrors those values for enforcement.

```yaml
rate_limiting:
  enabled: true
  global:   { requests: 25000, window_seconds: 60, burst: 5000 }
  user:     { requests: 10000, window_seconds: 60, burst: 2500, hourly_limit: 300000, daily_limit: 5000000 }
  ip:       { requests: 5000,  window_seconds: 60, burst: 1500, hourly_limit: 150000,  daily_limit: 1000000 }
  bot_multiplier: 1.5
  webhook_multiplier: 1.0
  admin_bypass: true
  internal_bypass: true
```

* Scopes are global, per-user, per-IP, per-route and per-resource, with token
  bucket, sliding window and fixed window algorithms selected per route.
  Tight route caps exist for login (`5/60s`), registration (`3/60s`), 2FA
  (`5/60s`), password reset (`3/hour`), message sends (`10/5s`) and uploads
  (`10/minute`), among others.
* `bot_multiplier: 1.5` gives bots a higher ceiling; a bot token is keyed to the
  bot's own principal, not its human owner's quota
  (`src/api/middleware/rate_limiting.py`).
* Bypass handling fails closed (`src/core/ratelimit/manager/bypass.py`): a
  config read failure or a raising hook grants no bypass. The internal bypass
  secret is read from a version-keyed policy snapshot and compared with
  `hmac.compare_digest` against `X-RateLimit-Bypass`; only server-set
  `is_internal` markers are trusted.
* Operator input is coerced before it reaches bucket arithmetic
  (`src/core/ratelimit/config_validation.py`): booleans, fractional floats and
  non-integer strings fall back to safe defaults with a warning. Bucket key
  components and total key length are bounded
  (`src/core/ratelimit/manager/constants.py`).

Clients should honour `429 Too Many Requests` and `Retry-After`, back off
exponentially with jitter, and avoid retry storms:

```bash
for attempt in 1 2 3 4; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    https://chat.example.com/api/v1/channels/123/messages)
  [ "$code" = 429 ] || break
  sleep $((2 ** attempt))
done
```

See [Rate limits](rate-limits.md) and
[Rate limiting configuration](deployment/configuration/config-rate-limiting.md).

## 6. SSRF and outbound URL validation

Any URL the server stores or fetches on a user's behalf passes through one
choke point, `URLValidator` in `src/utils/security.py`, wrapped by
`src/core/security/outbound.py`:

* **Scheme allow-list:** `http` and `https` only.
* **Host rules:** `localhost`, loopback and internal suffixes (`.local`,
  `.internal`) are blocked; all DNS answers are checked, not just the first.
* **IP rules:** private, loopback, link-local, reserved, multicast and
  unspecified addresses are rejected, plus CGNAT (`100.64.0.0/10`), NAT64
  (`64:ff9b::/96`), deprecated site-local (`fec0::/10`) and IPv4-mapped forms.
* **Parser differentials:** a literal backslash in the URL authority, embedded
  `user:pass@` credentials, and control/bidirectional characters are rejected
  before DNS resolution, because browsers/curl and `urlparse` otherwise
  disagree about which host is contacted.
* **DNS rebinding:** the validator returns `(hostname, resolved_ip)`. Callers
  must connect to the pinned IP and send the original hostname as `Host`
  (and as TLS SNI). A short, bounded resolution cache stores only successful
  public answers; failures are never cached.

Fail-closed call sites include: outbound profile/server URLs
(`src/core/security/outbound.py`), the media proxy
(`src/core/media/security/proxy.py`), embed URLs
(`src/core/embeds/validator/ssrf_gate.py`), webhook delivery and every redirect
hop (`src/core/webhooks/url_safety.py`), and request URL fields through the
`HttpUrl` schema type (`src/api/schemas/url_types.py`). If the validator cannot
be imported, those paths refuse the URL rather than allowing it.

### Media proxy specifics

The proxy connects to the validated IP; HTTPS uses `cert_reqs="CERT_REQUIRED"`
with `server_hostname`/`assert_hostname` set to the original host, so TLS
certificate verification is enforced (no disabled verification). Redirects are
not followed (3xx responses are rejected). Allowed types are `image/jpeg`,
`image/png`, `image/gif` and `image/webp` — SVG is excluded because it can carry
scripts — and declared types are checked against magic bytes with SVG polyglots
sniffed and rejected. Responses are streamed with a 10 MiB ceiling and hashed
before caching. See [Media configuration](deployment/configuration/config-media.md).

### Signed media URLs

`src/core/media/security/signing.py` signs URLs with HMAC-SHA256 over the
canonical path, file id, expiry and optional viewer id (`uid`). The default
expiry is `media.signing_expiry: 3600` seconds and is clamped to a 24-hour
maximum. Verification is constant-time, checks expiry, and requires the
presenting user to match the `uid` bound into the signature. Treat a signed URL
as a bearer credential.

## 7. Uploads and path confinement

Uploaded filenames and stored paths are attacker-influenced data and are never
joined to a base directory blindly:

* `safe_join` (`src/core/security/hardening/paths.py`) resolves the result and
  rejects anything outside the base using a resolved-path check, so `..`,
  absolute components, sibling prefixes (`<base>-evil`) and symlink escapes
  fail.
* `safe_storage_path` / `safe_storage_key`
  (`src/core/artifacts/storage/paths.py`) apply the same symlink-safe
  containment to artifact storage keys, with backslash and control-character
  rejection for Windows-style clients.
* `sanitize_header_filename` / `content_disposition`
  (`src/core/security/hardening/filenames.py`) keep a filename from splitting a
  `Content-Disposition` header: control characters are removed, only the final
  path component is kept, and the name is collapsed to `[A-Za-z0-9._-]`.
* `require_identifier` (`src/core/security/hardening/identifiers.py`) permits
  only plain ASCII SQL object names where identifiers must be interpolated;
  `bounded_int`/`parse_id` (`.../numbers.py`) reject booleans, fractions,
  homoglyph digits and out-of-range integers.

Uploaded content is size-limited by category in `media.size_limits` (images
10 MiB, video 100 MiB, documents 25 MiB, etc.), checked against declared
content types using magic bytes, and SVG is sanitized before storage when it is
explicitly allowed (`src/core/media/security/validation.py`). An optional
ClamAV-style scanner is disabled by default (`media.scanner_enabled: false`).

## 8. Transport security (TLS)

Most deployments should terminate TLS at a reverse proxy. If Plexichat serves
HTTPS directly:

```yaml
tls:
  enabled: true
  auto_generate_self_signed: false
  cert_path: /etc/plexichat/certs/server.crt
  key_path: /etc/plexichat/certs/server.key
  hostname: chat.example.com
  cert_days: 365
```

* `tls.enabled` defaults to `false`; missing or unreadable certificates when it
  is `true` abort startup rather than falling back to plain HTTP. Self-signed
  generation is for development only — it is disabled by default and not
  suitable for production.
* `src/core/tls/ssl_settings.py` enforces a hard TLS 1.2 floor (TLS 1.3
  preferred), an AEAD/forward-secret cipher list, server cipher preference,
  disabled compression and rejected legacy renegotiation. Weak operator cipher
  strings (RC4, 3DES, SHA-1 MACs, `@SECLEVEL` directives, `ALL`/`DEFAULT`, …)
  are refused.
* Certificate/hostname/pin strings are length- and format-checked
  (`src/core/tls/config_validation.py`), and cert/key paths are confined with
  `realpath`/`commonpath`, suffix checks and traversal/control-character
  rejection (`src/core/tls/path_validation.py`). Private keys written by the
  self-signed generator use mode `0600`.
* Successful chain/hostname/pin validations are cached in a bounded LRU+TTL
  (64 entries / 60 seconds) keyed by certificate hash, hostname and pins;
  failed validations are never cached.

Set `api.trusted_proxies` when behind a proxy so rate limiting, IP blocking and
authentication key on the real client IP from `X-Forwarded-For`. The runtime
documentation server has its own security headers (CSP, `X-Content-Type-Options:
nosniff`, `X-Frame-Options: SAMEORIGIN`, Referrer-Policy and Permissions-Policy)
in `static_client.security_headers`.

## 9. Encryption at rest

```yaml
messaging:
  encrypt_messages: true
  encrypt_attachments: true
media:
  encrypt_at_rest: true
  signing_key: "REPLACE_WITH_A_RANDOM_64_CHAR_HEX_VALUE"
  signing_expiry: 3600
encryption:
  aes_gcm: { key_length: 32, nonce_length: 12, tag_length: 16 }
  key_rotation_days: 180
authentication:
  encryption:
    require_secure_source: true
    hardware_root_of_trust:
      mode: any_secure        # any_secure | require_hardware | prefer_hardware
      require_hardware: false
      allow_env_fallback: true
    kek_validation:
      enabled: true
      min_entropy_bits_per_byte: 7.0
```

* Message content and attachments are encrypted before storage when
  `messaging.encrypt_messages` / `encrypt_attachments` are true (both default
  true). Media files on disk are encrypted when `media.encrypt_at_rest` is
  true (default).
* `media.signing_key` ships as `CHANGE_THIS_SIGNING_KEY`; on first startup
  `src/cli/main.py` generates a replacement with `secrets.token_hex(32)` and
  persists it. Set it explicitly in production so every replica shares the
  same value.
* Keys rotate every `encryption.key_rotation_days` (180) by default. The
  `encryption.aes_gcm` defaults (32-byte key, 12-byte nonce, 16-byte tag) use
  authenticated encryption.
* Keyring material is protected by Key Encryption Keys (KEKs). KEK sources are
  configured under `authentication.encryption` and `encryption.hsm` /
  `encryption.tpm` (environment variables, HSM or TPM), and KEK entropy is
  validated before use. `require_secure_source: true` fails startup when no
  secure KEK source is available. See [Keyrings](keyrings.md) for the full
  lifecycle, including rotation.

## 10. Operational hardening

* **CORS:** `api.cors_origins` is an explicit list, not `["*"]`; credentials are
  allowed only for those origins (`api.cors_allow_credentials: true`). Only list
  hosts that actually serve your web client.
* **Admin panel:** keep `admin_ui.host_restriction.enabled: true` and list only
  your administrative IPs. Never set `allowed_hosts: ["0.0.0.0/0"]`. Require
  OTP and force a password change on first login.
* **Self-test:** `selftest.enabled: false` by default. It is production-safe —
  random passwords, API-driven cleanup, no whole-table wipes — but keep
  `capture_stack_traces: false` and `exit_on_failure: false` in production.
  See [CLI overview](cli/overview.md).
* **Templates:** admin UI rendering escapes user-provided data and uses
  DOM-safe construction; do not reintroduce raw `innerHTML` with untrusted
  values. See [Admin hardening](admin-hardening.md).
* **Database:** monitor SQLite file/WAL growth and lock contention; migrate to
  PostgreSQL when you see frequent lock timeouts or sustained high write
  volume. See [Database](database.md) and
  [Database configuration](deployment/configuration/config-database.md).
* **Deployment:** a hardened compose/nginx example lives in
  [Hardened deployment](deployment/hardened.md) and
  [Production setup](deployment/docker/production-setup.md).

## 11. Related documentation

* [Authentication configuration](deployment/configuration/config-authentication.md)
* [API and server configuration](deployment/configuration/config-api.md)
* [Rate limiting configuration](deployment/configuration/config-rate-limiting.md)
* [Rate limits](rate-limits.md)
* [Admin security](admin/security.md)
* [Admin RBAC](admin/rbac.md)
* [OAuth scopes](oauth-scopes.md)
* [Keyrings](keyrings.md)
* [Configuration overview](configuration.md)
