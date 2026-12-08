# Security guide

This page describes the security behaviour implemented by the Plexichat server
and the configuration an operator should apply to keep a deployment hardened.
Every default quoted below comes from the committed configuration source of
truth, `src/config_defaults.py` together with
`src/config_defaults_authentication.py`; every enforcement detail names the
module that implements it. Obsolete key names such as
`authentication.sessions.session_lifetime_seconds`, `require_2fa` and
`allow_origins` do not exist and are silently ignored — do not copy them from
older deployment notes.

> Scope: this page covers the server. For web-client and admin-panel incident
> procedures see [Security logout](end-user/security-logout.md) and
> [Access blocked](end-user/access-blocked.md).

## 1. Source of truth and review workflow

Configuration defaults live in two modules:

* `src/config_defaults.py` — API, media, rate limiting, OAuth, encryption,
  admin UI, TLS, telemetry and static-client defaults.
* `src/config_defaults_authentication.py` — the entire `authentication`
  block: sessions, password policy, lockout, TOTP, passkeys and KEK policy.

Enforcement lives beside the feature it protects (for example
`src/core/auth/managers/session/lifecycle.py` for sessions,
`src/core/security/secrets.py` for token hygiene and
`src/utils/security.py` for outbound URLs). When you change a default, update
these modules first and then this page; do not treat a value in a deployment
example as authoritative. Generated configuration stamps the running server
version, so a config file from another build is not a reliable reference.

## 2. Production checklist

The following overrides the development defaults where a production
deployment needs a decision. Everything not shown keeps its safe default.

```yaml
application:
  environment: production          # default: development

api:
  debug: false                     # default: true
  trusted_proxies: ["10.0.0.0/8"]  # default: [] — set behind a reverse proxy
  trust_x_forwarded_for: true      # default: false — only with trusted_proxies
  cors_origins: ["https://chat.example.com"]  # replace the localhost defaults
  cors_allow_credentials: true

authentication:
  sessions:
    expire_hours: 168              # 7 days (default)
    absolute_timeout_hours: 720    # hard ceiling from session creation
    max_per_user: 10
    extend_on_activity: true
    extend_threshold_hours: 24
    trusted_expire_hours: 720
  security:
    max_failed_attempts: 5
    lockout_duration_minutes: 15
    lockout_min_distinct_ips: 2
    token_verify_rate_limit: 100
    token_binding: false           # true only on controlled networks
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
  signing_key: "REPLACE_WITH_A_RANDOM_64_CHAR_HEX_VALUE"  # default: CHANGE_THIS_SIGNING_KEY
  signing_expiry: 3600

tls:
  enabled: false                   # terminate TLS at the proxy, or set true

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

* `api.debug: false`, an explicit `api.cors_origins` list (never `*`), and a
  populated `api.trusted_proxies` when a proxy rewrites client addresses.
* TLS terminated at a trusted reverse proxy, or `tls.enabled: true` with
  operator-managed certificates. See
  [Transport security](#11-transport-security-tls).
* All four `authentication.password.*` complexity flags left enabled.
* `admin_ui.require_otp: true` and a narrow
  `admin_ui.host_restriction.allowed_hosts`; the default is
  `["127.0.0.1", "localhost", "::1"]`.
* `authentication.encryption.require_secure_source: true` with KEKs from a
  secure source. See [Encryption at rest](#12-encryption-at-rest-and-key-material).
* `media.signing_key` replaced with a random value shared by every replica.

## 3. Credentials and trust boundaries

`src/core/auth/tokens.py` mints every bearer credential with a strict
`[prefix.]<id>.<secret>` grammar. `parse_token` rejects non-strings, bodies
longer than 512 characters, non-canonical ids (only positive decimal integers
up to `2**63-1`), secrets that are not base64url of 8–128 characters, and
unknown prefixes; a rejected credential becomes an authentication denial,
never a partial token.

| Credential | Shape / presentation | Used for |
| --- | --- | --- |
| User session token | `<id>.<secret>`, sent as `Authorization: Bearer <token>` | REST and WebSocket client sessions |
| Bot token | `bot.<id>.<secret>`, sent as `Authorization: Bot <token>` | Bot accounts; permissions delegated by the owner |
| Gateway ticket | `wst.<id>.<secret>` | One-time WebSocket handshake credential |
| Email / 2FA challenge token | `email.<id>.<secret>` / `2fa.<id>.<secret>` | Verification and challenge flows |
| Admin access token | `X-API-Access-Token: <token>` | Optional closed-deployment gate |

Only the secret is stored for verification: `hash_token` produces a SHA-256
hex digest and `verify_token_hash` compares it in constant time after
validating both operands. The cache key for a verified verdict is itself a
SHA-256 digest of the presented token (`safe_token_cache_key`), so live tokens
do not sit in a shared cache keyspace.

Example authenticated call:

```bash
TOKEN="<session token from login>"
curl -sS -H "Authorization: Bearer $TOKEN" \
  https://chat.example.com/api/v1/users/@me
```

Admin access tokens are created with a `scope_mode` (the creation API defaults
to `none`); rotation and usage tracking go through the admin token API. See
[API authentication](api/authentication.md) and
[API and server configuration](deployment/configuration/config-api.md).

## 4. Sessions: creation, verification, rotation, revocation

Defaults in `src/config_defaults_authentication.py`:

```yaml
sessions:
  token_bytes: 32          # 256 bits of entropy
  expire_hours: 168        # 7 days
  absolute_timeout_hours: 720
  max_per_user: 10
  extend_on_activity: true
  extend_threshold_hours: 24
  trusted_expire_hours: 720
  trusted_extend_threshold_hours: 168
```

The behaviour below is implemented by the
`src/core/auth/managers/session/` package (`lifecycle.py` for creation,
rotation and revocation; `verification.py` for token verification):

* A session row stores only `token_hash`, never the plaintext secret. Trust is
  looked up server-side from `auth_devices.trusted` by the session's device id,
  never from a client-supplied fingerprint. A trusted device uses
  `trusted_expire_hours`; all other sessions use `expire_hours`.
* `absolute_timeout_hours` is a ceiling measured from session creation. Idle
  extension may move `expires_at` forward, but a session can never outlive the
  absolute timeout.
* `max_per_user` is enforced *after* the new row is inserted, with one guarded
  `UPDATE` that revokes exactly the oldest excess sessions by `last_activity`.
  Concurrent logins therefore converge on the cap instead of overshooting it;
  evicted sessions have their gateway connections closed.
* Verification refreshes `last_activity`. With `extend_on_activity: true`, a
  session whose remaining lifetime is inside `extend_threshold_hours` is
  re-armed to the full duration; trusted devices use their own threshold and
  duration.
* Verified verdicts are memoised for a short window (the `_verify_token`
  decorator uses a 10-second TTL). The cache is skipped entirely for malformed
  input and for `wst.` tickets; IP/User-Agent binding is folded into the cache
  key and the verification rate limit is enforced before the cache lookup, so
  neither control can be bypassed by a cached verdict. Revocation invalidates
  the `token_verify:` namespace.
* Refresh rotates the secret, records the pre-rotation token in a replay guard
  and revokes the session when that token is presented again. It also applies
  the absolute ceiling and re-checks binding context before changing state.
* Gateway tickets expire after 60 seconds, are bound to the issuing session,
  and are consumed with a single guarded `UPDATE`; a ticket whose `used` flag
  is already set, or whose row count cannot be confirmed, is rejected.
* A bot token is a delegation of its owner's authority. On every verification
  its permissions are intersected with the owner's *current* grants, and the
  token is denied if the owner is locked or in a non-active deletion state.

Keep `token_bytes` at or above 16; values above 32 add no practical strength.
See [WebSocket connection](websocket/connection.md) for the gateway handshake.

## 5. Passwords, hashing, 2FA and passkeys

Password policy defaults: minimum length 12, maximum 128, and all four
complexity flags (`require_uppercase`, `require_lowercase`, `require_digit`,
`require_special`) enabled. The admin UI has its own policy under
`admin_ui.security.password_policy` (also 12, with a
`prevent_common_passwords` flag).

Passwords receive a server-side pepper before Argon2id:
`encryption.password_pepper` is enabled by default with `current_id: v1` and a
single keyring-backed pepper. Old pepper ids remain verifiable after rotation,
and a successful login with a stale-pepper hash is transparently rehashed.
Argon2 parameters come from `encryption.argon2`: `time_cost: 3`,
`memory_cost: 65536` (64 MiB), `parallelism: 2`, `hash_length: 32`,
`salt_length: 16`. Do not lower `memory_cost` or `time_cost` to speed up login;
scale `parallelism` or add caching instead. See
[Password guidance](end-user/password-guidance.md).

TOTP defaults are `issuer: "Plexichat"`, `digits: 6`, `interval: 30`,
`backup_code_count: 10`, `backup_code_length: 8`. Require a second factor for
every admin account with `admin_ui.require_otp: true` — the key is
`require_otp`, not `require_2fa`. See
[Two-factor authentication](end-user/two-factor-authentication.md).

Passkeys are enabled by default under `authentication.passkeys`
(`challenge_ttl_seconds: 300`, with `rp_id` and `origin` populated from
environment variables). See [Passkeys](end-user/passkeys.md).

## 6. Authorization: admin RBAC and OAuth scopes

### 6.1 Admin RBAC

The admin panel uses role-based access control implemented in
`src/core/admin/permissions.py`; `admin_ui.rbac.enabled` defaults to `true`
with `default_role: super_admin`.

* `PERMISSION_SCOPES` is the closed vocabulary of admin scopes, for example
  `users.read`, `users.force_purge`, `servers.delete`, `config.security`,
  `admin.security.tokens` and `admin.audit.read`. Wildcards (`*` and
  `scope.*`) are reserved for seeded system roles.
* `DELEGABLE_PERMISSIONS` excludes wildcards, and
  `validate_delegable_permissions` rejects wildcard keys, unknown scopes,
  non-string keys and non-boolean values in role create/update payloads.
* Only an explicit JSON `true` grants a scope (`_is_granted`). `"false"`, `1`
  and `[]` fail closed, so a malformed role payload grants nothing.
* Hierarchy checks use role position: an admin can manage only admins or roles
  strictly below its own highest position, and system roles require a
  super-admin. Privilege mutations invalidate the request-scoped role,
  position and grant caches so a revoked scope takes effect immediately.
* Destructive actions in `APPROVAL_REQUIRED_ACTIONS` (user/server deletion,
  `config.security`, role changes, migrations, bulk reindex and artifact
  force-delete) require approval. Operators may extend but never shrink that
  set through `admin_ui.approval_workflows.require_approval_for`.
* Admin sessions are separate from user sessions: `require_otp: true` demands a
  one-time password, `session_timeout_minutes` defaults to 480 and
  `max_concurrent_sessions` to 3. `admin_ui.audit` logs to both file and
  database, and privileged mutations are forced to the database audit table.

See [Admin RBAC](admin/rbac.md), [Admin security](admin/security.md) and
[Audit logging](admin/audit-logging.md). A worked deployment is in
[Hardened deployment](deployment/hardened.md).

### 6.2 OAuth and application scopes

`src/core/applications/oauth/scopes.py` defines the scope model. Defaults in
`src/config_defaults.py` under `oauth`:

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

* Valid scopes are the fixed `VALID_SCOPES` set: `identify`, `email`,
  `guilds`, `guilds.join`, `guilds.members.read`, `bot`,
  `applications.commands`, `applications.commands.update`, `messages.read` and
  `webhook.incoming`. `guilds.members.read` and `messages.read` are the
  privileged scopes.
* A request may carry at most 20 scopes and each must match
  `^[a-z][a-z0-9._-]{0,63}$`. An application's `allowed_scopes` ceiling is
  validated the same way and requested scopes must be a subset of it.
* State has a 600-second TTL, a per-IP cap and browser binding via an
  `HttpOnly` cookie when `state_cookie_required` is true. PKCE is on by
  default.

`oauth.google/github/microsoft.client_id` and `client_secret` are empty by
default; never commit real secrets. See [OAuth scopes](oauth-scopes.md) and
[OAuth integration](client-development/oauth-integration.md).

## 7. Secret handling and log redaction

Plexichat treats comparison, transient secret bytes and log output as separate
problems, each with one shared implementation:

* **Constant-time comparison.** `src/core/security/secrets.py` exposes
  `constant_time_compare` (UTF-8 encoded for `hmac.compare_digest`), plus
  `sign_token` / `verify_token` (HMAC-SHA256, fixed-length 64-character hex,
  constant-time). Token keys outside 16–256 bytes are refused.
* **Scrubbing.** `SecretBuffer` keeps secret material in a mutable `bytearray`,
  zeroes it on `clear()` and on context exit, and raises if used after
  scrubbing. Immutable `str`/`bytes` cannot be reliably erased, so
  `scrub_secret` returns `False` for them rather than pretending to erase.
* **Audit fields.** `src/core/security/audit.py` bounds records to 50 fields of
  512 characters each, strips control characters (including Unicode line
  separators and bidi controls) and redacts secret-bearing keys such as
  `password`, `token`, `client_secret`, `session_id` and `bypass_secret`, as
  well as Bearer, Basic and `key=value` patterns to `[REDACTED]`.
* **Free-form redaction.** `src/core/telemetry/scrubbing.py` recursively walks
  log, audit and export data, bounded to 12 levels, 4,096 items and 64 KiB. It
  replaces JWTs, PEM private keys, `Bearer`/`Basic` values and provider key
  prefixes, and neutralises ANSI escapes and control characters so a forged
  log line cannot repaint a terminal.
* **Config secrets.** Use environment interpolation (`${VAR}` / `${VAR:-}`)
  for database credentials, OAuth secrets, S3 keys and KEKs. See
  [Configuration overview](configuration.md). Never commit secret material.

Generate a random KEK-like value with:

```bash
openssl rand -hex 32
```

## 8. Abuse controls and rate limiting

`src/config_defaults.py` is the single source of truth for documented
defaults; enforcement reads runtime config and keeps its fallbacks aligned.

```yaml
rate_limiting:
  enabled: true
  global: { requests: 25000, window_seconds: 60, burst: 5000 }
  user:   { requests: 10000, window_seconds: 60, burst: 2500, hourly_limit: 300000, daily_limit: 5000000 }
  ip:     { requests: 5000,  window_seconds: 60, burst: 1500, hourly_limit: 150000,  daily_limit: 1000000 }
  bot_multiplier: 1.5
  webhook_multiplier: 1.0
  admin_bypass: true
  internal_bypass: true
```

* Limits are scoped globally, per user, per IP and per route (the committed
  defaults include route caps for static HTML and assets). Bots receive a
  higher ceiling through `bot_multiplier`.
* `authentication.security` adds login-oriented controls:
  `max_failed_attempts: 5`, `lockout_duration_minutes: 15`,
  `lockout_min_distinct_ips: 2` and `failed_login_window_minutes: 15`.
  Requiring failures from two distinct IPs stops one host from locking out a
  known username.
* `token_verify_rate_limit: 100` applies a per-IP, 60-second budget to token
  verification in the session verifier
  (`src/core/auth/managers/session/verification.py`, `check_rate_limit`).
* `token_binding: true` binds a session to the client IP and User-Agent via
  blind indexes compared with `hmac.compare_digest`. Binding is mandatory when
  enabled: missing or corrupt binding material is rejected, not allowed
  through. Expect mobile and VPN users to break, so enable it only on
  controlled networks.

Clients should honour `429 Too Many Requests` and `Retry-After`, back off with
jitter and avoid retry storms:

```bash
for attempt in 1 2 3 4; do
  code=$(curl -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" \
    https://chat.example.com/api/v1/channels/123/messages)
  [ "$code" = 429 ] || break
  sleep $((2 ** attempt))
done
```

See [Rate limits](rate-limits.md),
[Rate limiting configuration](deployment/configuration/config-rate-limiting.md)
and [Authentication configuration](deployment/configuration/config-authentication.md).

## 9. Outbound URLs and SSRF

Any URL the server resolves or fetches on a user's behalf should pass through
`URLValidator` in `src/utils/security.py`:

* **Scheme allow-list:** `http` and `https` only.
* **Host rules:** the built-in blocked set covers `localhost`, `127.0.0.1`,
  `::1`, `0.0.0.0`, `localhost.localdomain` and `local`; `.local` and
  `.internal` suffixes are also rejected.
* **IP rules:** private, loopback, link-local, reserved, multicast and
  unspecified addresses are rejected, together with CGNAT (`100.64.0.0/10`),
  NAT64 (`64:ff9b::/96`), deprecated site-local (`fec0::/10`) and IPv4-mapped
  forms. Every DNS answer is checked, not just the first.
* **Parser differentials:** a literal backslash in the authority is rejected
  before DNS, because `urlparse` and browser/curl-style clients otherwise
  disagree about which host is contacted.
* **DNS rebinding:** the validator returns `(hostname, resolved_ip)`. Callers
  must connect to the pinned IP and send the original hostname as `Host` (and
  as TLS SNI); `pinned_request_target` builds exactly that request tuple and
  drops any embedded userinfo. Only successful public answers are memoised in
  a short-TTL resolution cache; failures are never cached.

The self-test harness temporarily allows loopback literals when the
`PLEXICHAT_SELF_TEST` environment variable is set; without it those URLs stay
blocked. Media fetching is governed by `media.proxy_enabled` (default `true`)
and `media.proxy_max_size` (10 MiB); see
[Media configuration](deployment/configuration/config-media.md).

## 10. Uploads and path confinement

Uploaded filenames and storage keys are attacker-influenced data and are never
joined to a trusted base directory blindly. `safe_join` in
`src/core/security/hardening/paths.py` resolves the candidate with `realpath`
and rejects anything outside the base, so `..` components, sibling prefixes
such as `<base>-evil`, and symlink escapes all fail.

Uploaded content is bounded by `media.size_limits` (images 10 MiB, video
100 MiB, audio 50 MiB, documents 25 MiB, avatars 5 MiB, others 10 MiB) and
declared types are checked against the `media.allowed_types` lists; the image
list is `image/jpeg`, `image/png`, `image/gif` and `image/webp`. An optional
scanner is off by default (`media.scanner_enabled: false`). Signed media URLs
are configured with `media.signing_key` and `media.signing_expiry: 3600`;
treat a signed URL as a bearer credential and share one signing key across all
replicas.

## 11. Transport security (TLS)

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

* `tls.enabled` defaults to `false`; `auto_generate_self_signed` defaults to
  `false` as well and is for development only.
* `src/core/tls/ssl_settings.py` enforces a hard TLS 1.2 floor (TLS 1.3
  preferred), an AEAD/forward-secret cipher suite with server preference,
  compression disabled and legacy renegotiation refused. Operator cipher
  strings are validated: RC4, 3DES, SHA-1 MACs, export ciphers, `@` directives
  and broad aliases such as `ALL` or `DEFAULT` are rejected, and a certificate
  or key that cannot be loaded aborts startup rather than falling back to
  plaintext.
* Set `api.trusted_proxies` when behind a proxy so client-address-based
  decisions use the real address from `X-Forwarded-For`. `trust_x_forwarded_for`
  defaults to `false` and must not be enabled without trusted proxies.
* The bundled documentation server applies its own response headers
  (`static_client.security_headers`): a content security policy,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`,
  Referrer-Policy and Permissions-Policy.

## 12. Encryption at rest and key material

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
  password_pepper: { enabled: true, current_id: "v1" }
  hsm: { enabled: false }
  tpm: { enabled: true, label: "PLEXICHAT_KEK_V2" }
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
  true); media files on disk are encrypted when `media.encrypt_at_rest` is true.
* `media.signing_key` ships as `CHANGE_THIS_SIGNING_KEY`; set it explicitly in
  production so every replica signs and verifies with the same value.
* Keys rotate every `encryption.key_rotation_days` (180) by default. The
  `encryption.aes_gcm` defaults (32-byte key, 12-byte nonce, 16-byte tag) use
  authenticated encryption.
* Keyring material is protected by Key Encryption Keys (KEKs). Sources are
  configured under `authentication.encryption` and `encryption.hsm` /
  `encryption.tpm` (with the default TPM label `PLEXICHAT_KEK_V2`), and KEK
  entropy is validated before use. `require_secure_source: true` fails startup
  when no secure KEK source is available. See [Keyrings](keyrings.md) for the
  full lifecycle, including rotation.

## 13. Operational practices

* **CORS:** `api.cors_origins` is an explicit list rather than `["*"]`, and
  credentials are allowed only for those origins
  (`api.cors_allow_credentials: true`). List only hosts that serve your client.
* **Admin panel:** keep `admin_ui.host_restriction.enabled: true` and restrict
  `allowed_hosts` to your administrative addresses. Never use a
  catch-all address. Require OTP and keep
  `force_password_change_first_login: true`.
* **Self-test:** `selftest.enabled` defaults to `false`. `capture_stack_traces`
  defaults to `true` and `exit_on_failure` to `false`; keep those settings in
  production unless you explicitly need different behaviour. See
  [CLI overview](cli/overview.md).
* **Templates:** do not reintroduce raw `innerHTML` with untrusted values in
  the admin UI. See [Admin hardening](admin-hardening.md).
* **Database:** monitor file/WAL growth and lock contention, and migrate to
  PostgreSQL when you see frequent lock timeouts. See
  [Database](database.md) and
  [Database configuration](deployment/configuration/config-database.md).
* **Deployment:** hardened compose/nginx examples live in
  [Hardened deployment](deployment/hardened.md) and
  [Production setup](deployment/docker/production-setup.md).

## 14. Related documentation

* [Authentication configuration](deployment/configuration/config-authentication.md)
* [API and server configuration](deployment/configuration/config-api.md)
* [Rate limiting configuration](deployment/configuration/config-rate-limiting.md)
* [Media configuration](deployment/configuration/config-media.md)
* [Rate limits](rate-limits.md)
* [Admin security](admin/security.md)
* [Admin RBAC](admin/rbac.md)
* [Audit logging](admin/audit-logging.md)
* [OAuth scopes](oauth-scopes.md)
* [Keyrings](keyrings.md)
* [Configuration overview](configuration.md)
