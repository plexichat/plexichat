# Hardening the admin surface

The admin API and the standalone admin UI are the most privileged surfaces in Plexichat. Harden them before the server is reachable from anything other than `localhost`.

This guide describes the defaults shipped in `src/config_defaults.py` together with the checks actually enforced by `check_host_restriction` and `require_admin_permission` in `src/api/routes/admin/utils.py` and by the permission engine in `src/core/admin/permissions.py`.

With shipped defaults, the admin UI is enabled at `/admin` and redirects to `/api/v1/admin/ui`; the admin API is mounted at `{api.api_prefix}{admin_ui.path}`, i.e. `/api/v1/admin` (`src/api/routes/__init__.py`, `src/api/app.py`). Admin sessions are opaque bearer tokens produced with `secrets.token_urlsafe(32)` (`src/core/admin/auth/session_mixin.py`) — they are not JWTs.

## 1. Keep the surface on loopback

`server.host` defaults to `127.0.0.1` and `server.port` to `8000`. Keep that binding and put a TLS-terminating reverse proxy in front of it; do not publish the raw port.

Every admin route calls `check_host_restriction` before doing any work. That function enforces these layers, in order:

1. **Provisional-license host allowlist.** A provisional/test license may only administer the instance from its allowed hosts (localhost by default). A request from any other client IP is rejected with `403`. The check fails closed if the licensing module cannot be imported.
2. **`admin_ui.enabled`.** When disabled, admin routes return `404`.
3. **Proxy-spoofing guard.** If `get_client_ip` reports a loopback address but the direct peer is neither loopback nor listed in `api.trusted_proxies`, the request is rejected with `403`.
4. **`admin_ui.host_restriction`.** While `enabled` is `true`, the client IP must appear in `allowed_hosts`; otherwise the request is rejected with `403`.

A fully authenticated self-test request (valid internal secret, localhost peer, and a populated `request.state.user`) skips only the provisional-license and host-allowlist layers — it never bypasses the `admin_ui.enabled` gate or the proxy-spoofing guard.

An explicit `allowed_hosts` value from the config file wins over the merged defaults. This matters because the config deep merge can re-add the default loopback entries to a narrowed list; the raw-file value is cached so your explicit allowlist stays authoritative.

```yaml
server:
  host: "127.0.0.1"
  port: 8000

api:
  api_prefix: "/api/v1"
  trusted_proxies: []   # add your proxy IP only when it sets X-Forwarded-For

admin_ui:
  enabled: true
  path: "/admin"
  host_restriction:
    enabled: true
    allowed_hosts: ["127.0.0.1", "localhost", "::1"]
  allowed_origins: []
```

TLS is disabled by default. To enable it in the application:

```yaml
tls:
  enabled: true
  auto_generate_self_signed: false
  cert_path: "/etc/plexichat/certs/server.crt"
  key_path: "/etc/plexichat/certs/server.key"
  hostname: "chat.example.com"
  cert_days: 365
```

For a reverse-proxy and Compose setup, see the [hardened deployment guide](deployment/hardened.md). For how the config file is located and overridden, see the [configuration guide](configuration.md).

## 2. Authenticate with opaque sessions and least-privilege scopes

Admin login is `POST /api/v1/admin/login`. The request body has `username` and `password`; the response `status` is one of `success`, `otp_required`, `otp_setup_required`, or `password_change_required`, and `token` carries the opaque session token on success. When OTP is required, verification continues at `POST /api/v1/admin/verify-otp` (`src/api/routes/admin/auth.py`, `src/api/schemas/admin/admin_auth.py`).

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/admin/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"<admin-username>","password":"<strong-password>"}'
```

Use the returned token as `Authorization: Bearer <token>`. `require_admin_permission` (`src/api/routes/admin/utils.py`) validates the session and then checks one specific scope in a single call; it raises `401` for an invalid/expired token, `403` for insufficient permissions, and `500` when the database is unavailable. Sensitive or state-changing routes depend on it rather than on authentication alone.

Scope names are defined by `PERMISSION_SCOPES` in `src/core/admin/permissions.py` — for example `users.read`, `users.force_purge`, `servers.delete`, `reports.read`, and `maintenance`. Grant only the scopes each operator needs.

Wildcard keys are rejected where permissions are *stored*: `validate_permission_dict` in `src/core/servers/permission_utils.py` refuses `*` and `namespace.*` keys (and unknown keys, non-boolean values, and control characters) because `has_permission` expands wildcards into full grants. Admin scopes themselves live in `src/core/admin/permissions.py`; do not confuse the two vocabularies. See [RBAC](admin/rbac.md) for role management.

Use these shipped defaults as the baseline:

```yaml
admin_ui:
  require_otp: true
  force_password_change_first_login: true
  session_timeout_minutes: 480
  max_concurrent_sessions: 3
  rbac:
    enabled: true
    default_role: "super_admin"
  security:
    password_policy:
      min_length: 12
      require_uppercase: true
      require_lowercase: true
      require_numbers: true
      require_special_chars: true
      prevent_common_passwords: true
    session:
      max_concurrent_sessions: 3
      timeout_idle_minutes: 30
```

Note that `rbac.default_role` ships as `super_admin`. Assign each operator an explicit, narrower role before you add more admin accounts.

## 3. Rate-limit and lock out login attempts

Two independent limit families apply:

* The admin login brute-force gate uses `admin_ui.rate_limit` (`max_attempts: 5`, `window_seconds: 300`, `lockout_seconds: 900`). Exceeding it produces `429` on `/login`.
* Global request limiting is controlled by `rate_limiting.enabled` (default `true`). Shipped token-bucket defaults are global `25000` requests per `60` s (burst `5000`), per user `10000` per `60` s (burst `2500`, hourly `300000`, daily `5000000`), and per IP `5000` per `60` s (burst `1500`, hourly `150000`, daily `1000000`).

```yaml
rate_limiting:
  enabled: true
  global: {requests: 25000, window_seconds: 60.0, burst: 5000}
  user:   {requests: 10000, window_seconds: 60.0, burst: 2500, hourly_limit: 300000, daily_limit: 5000000}
  ip:     {requests: 5000,  window_seconds: 60.0, burst: 1500, hourly_limit: 150000,  daily_limit: 1000000}

admin_ui:
  rate_limit:
    max_attempts: 5
    window_seconds: 300
    lockout_seconds: 900
```

These are defaults and can be overridden; see [rate limits](rate-limits.md) for the full tier and response format.

## 4. Gate destructive actions twice

Destructive maintenance needs both an approval gate and a deliberate confirmation phrase.

The approval workflow config lives under `admin_ui.approval_workflows`. By default `users.force_purge`, `users.delete`, and `servers.delete` require approval by `2` admins within `48` hours. `check_admin_permission` returns `AdminPermission(requires_approval=..., approval_id=...)` when an action is gated (`src/core/admin/permissions.py`), and approval requests are managed in `src/api/routes/admin/approvals.py`.

`single_admin_bypass` defaults to `true`: with exactly one row in `admin_users`, the action bypasses approval. Set it to `false` when you actually require two distinct admins.

On top of that, `require_destructive_confirmation` (`src/api/routes/admin/utils.py`) requires an exact, action-specific phrase for the hardest operations; dry runs are exempt. The phrases are defined in `_DESTRUCTIVE_CONFIRMATIONS`:

| Action | Required `confirmation` value |
|---|---|
| `migrations.rollback` | `ROLLBACK MIGRATION` |
| `migrations.apply` | `APPLY MIGRATION` |
| `migrations.apply_all` | `APPLY ALL MIGRATIONS` |
| `search.reindex` | `REBUILD SEARCH INDEX` |

An unknown action or a missing/mismatched phrase fails closed. Migration versions passed to admin routes are additionally restricted to exactly three digits by `validate_migration_version`, so a version string can never become a path fragment during module loading.

```yaml
admin_ui:
  approval_workflows:
    enabled: true
    single_admin_bypass: false
    require_approval_for:
      - "users.force_purge"
      - "users.delete"
      - "servers.delete"
    approval_required_admins: 2
    approval_timeout_hours: 48
    auto_approve_after_hours: 72
```

See [admin operations](admin/operations.md) and the [migration reference](migration-reference.md) for the operational procedures these gates protect.

## 5. Turn on auditing

Audit settings are under `admin_ui.audit`. File and database logging are both enabled by default, sensitive actions are always written to the database, and retention is `365` days.

```yaml
admin_ui:
  audit:
    log_to_file: true
    log_to_database: true
    sensitive_actions_always_db: true
    retention_days: 365
```

See [audit logging](admin/audit-logging.md) for how to query audit records. Admin error responses use a consistent JSON envelope; see [errors](errors.md).

## Verification checklist

Before exposing the service, confirm all of the following against your deployed config:

1. `server.host` is `127.0.0.1` and the public interface is a TLS reverse proxy (`tls.enabled: true` if TLS is terminated in the app).
2. `admin_ui.host_restriction.enabled: true` with an `allowed_hosts` list containing only addresses you trust, and `api.trusted_proxies` limited to your real proxies.
3. `admin_ui.require_otp: true`, `force_password_change_first_login: true`, and every admin has an explicit role narrower than `super_admin`.
4. `rate_limiting.enabled: true` and `admin_ui.rate_limit.lockout_seconds` is set.
5. `approval_workflows.enabled: true`, `single_admin_bypass: false`, and `require_approval_for` covers destructive actions.
6. `admin_ui.audit.log_to_database: true`.

## Sources

| Topic | Authoritative committed source |
|---|---|
| Defaults for every key shown here | `src/config_defaults.py` |
| Host gate, session auth, permission wrapper, confirmation phrases, version validation | `src/api/routes/admin/utils.py` |
| Admin login/OTP endpoints and response shape | `src/api/routes/admin/auth.py`, `src/api/schemas/admin/admin_auth.py` |
| Scope vocabulary and approval signal | `src/core/admin/permissions.py` |
| Opaque session tokens | `src/core/admin/auth/session_mixin.py` |
| Wildcard-key rejection for stored role permissions | `src/core/servers/permission_utils.py` |
| Admin router mount path and `/admin` redirect | `src/api/routes/__init__.py`, `src/api/app.py` |
