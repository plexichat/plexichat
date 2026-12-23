# Hardened deployment profile (FI-like)

This runbook describes a concrete hardened deployment profile for Plexichat in financial-institution-like (FI-like) environments. It is written against the configuration defaults, request gates, and Compose assets committed at `HEAD`, and it says explicitly when a setting is only a configuration key with no committed enforcement. It builds on [Admin hardening](../admin-hardening.md) and [Load testing and capacity](load-testing.md).

> **Scope and honesty.** This profile addresses TLS termination at the edge, strict origins/hosts/CORS, admin restrictions, malware scanning, least-privilege credentials, audit/retention, and secret handling. It is not a compliance certification. Validate the controls against your regulator/framework (SOC 2, PCI DSS, GLBA, and so on), your threat model, and your change-management process before production use.

## 1. What the profile actually ships

All paths are relative to `plexichat/` (the backend repository root).

| Artifact | Committed at `HEAD`? | Purpose |
|---|---|---|
| `docs/deployment/hardened/docker-compose.hardened.yml` | Yes | Override: sets `PLEXICHAT_CONFIG=/app/config/hardened.yaml`, `NO_STRICT_CONFIG=false`, `SCANNER_ENABLED=true`; binds backend HTTP (`8000`) and RTP/UDP (`30000-30100`) to loopback; lets `client` publish `80`/`443`; removes RustFS host ports; mounts the hardened nginx template; lowers ClamAV scan limits. |
| `docs/deployment/hardened/nginx.hardened.conf` | Yes | Edge TLS termination reference: HTTP-to-HTTPS redirect, TLS 1.2/1.3, HSTS, security headers, proxy headers, locations for `/api/`, `/docs`, `/openapi.json`, `/redoc`, `/admin`, and `/gateway`, plus an optional `geo $admin_allowed` hook. |
| `docs/deployment/hardened/.env.hardened.example` | Yes | Secret names/template only: no real secrets. Copy to `.env`. |
| `config/hardened.yaml` | **No** | The compose override points the backend at this path, but no such file is committed. You must create it locally before booting the hardened stack; otherwise the backend has no config file at that path. |

The stock `docker/docker-compose.yml` uses `PLEXICHAT_CONFIG=/app/config/docker-config.yaml`, a file generated on first boot from env overrides. The hardened override deliberately switches to an operator-supplied file. The `./config` directory is mounted **writable** because the server rewrites config on start (it applies env overrides and fills in `media.signing_key`); treat the overlay as deployment-local, keep it out of version control where it holds generated secrets, and restrict it to `chmod 600`.

### Create the overlay

Write `config/hardened.yaml` before starting the stack. Every key below exists in `src/config_defaults.py`, `src/config_defaults_authentication.py`, or is read by `src/api/config.py`; replace `example.invalid` and the proxy CIDR with your values.

```yaml
application:
  environment: production

server:
  host: 127.0.0.1
  port: 8000

api:
  api_prefix: /api/v1
  debug: false
  cors_origins:
    - https://chat.example.invalid
  cors_allow_credentials: true
  cors_allow_methods: [GET, POST, PUT, PATCH, DELETE, OPTIONS]
  cors_allow_headers:
    - Authorization
    - Content-Type
    - X-Requested-With
    - Accept
    - Origin
    - Range
    - X-API-Access-Token
  allow_wildcard_cors: false
  trusted_proxies:
    - 10.0.0.0/8          # your edge proxy IP/CIDR only
  docs_url: null          # disable public OpenAPI/Swagger if not needed
  redoc_url: null
  openapi_url: null

websocket:
  allowed_origins:
    - https://chat.example.invalid

admin_ui:
  enabled: true
  path: /admin
  require_otp: true
  force_password_change_first_login: true
  session_timeout_minutes: 480
  max_concurrent_sessions: 3
  host_restriction:
    enabled: true
    allowed_hosts:
      - 127.0.0.1
      - localhost
      - ::1
      - 10.0.0.0/8        # management proxy/jump host only when required
  allowed_origins: []
  blocked_ips: []
  rate_limit:
    max_attempts: 5
    window_seconds: 300
    lockout_seconds: 900
  approval_workflows:
    enabled: true
    single_admin_bypass: false
    approval_required_admins: 2
    approval_timeout_hours: 48
    require_approval_for:
      - users.force_purge
      - users.delete
      - servers.delete
  audit:
    log_to_file: true
    log_to_database: true
    sensitive_actions_always_db: true
    retention_days: 365

media:
  storage_backend: s3
  encrypt_at_rest: true
  scanner_enabled: true
  scanner_host: clamav
  scanner_port: 3310

rate_limiting:
  enabled: true
  admin_bypass: false
  internal_bypass: false

tls:
  enabled: false          # TLS terminates at the edge proxy
  auto_generate_self_signed: false

docs:
  enabled: false

authentication:
  accounts:
    allow_registration: false
  security:
    session_cookie_secure: true
```

Two notes on list handling:

* `ConfigLoader._deep_merge` concatenates and deduplicates string lists when merging defaults with a loaded file (`src/utils/common_utils/utils/config/core.py`). However, the loader restores a small set of security allowlists **verbatim from the raw file** so a deliberate narrowing is not silently widened: `api.cors_origins`, `api.cors_allow_methods`, `api.cors_allow_headers`, `embeds.url_preview.allowed_schemes`, and `admin_ui.host_restriction.allowed_hosts` (`src/utils/common_utils/utils/config/__init__.py`). The admin gate also re-reads the raw file for its host allowlist (`src/api/routes/admin/utils.py`). Still verify the effective values after boot.
* `api.trust_x_forwarded_for` exists in the defaults but no committed gate consumes it. Proxy trust is implemented through `api.trusted_proxies`: `src/server/lifecycle.py` uses it for uvicorn's `forwarded_allow_ips`, and `src/api/routes/admin/utils.py` uses it to reject spoofed admin requests. Set `trusted_proxies` explicitly; never add arbitrary networks.

## 2. Reverse proxy and TLS

1. **Terminate TLS at the edge.** Mount real CA-issued certificates as `fullchain.pem` and `privkey.pem` into the `certs` volume consumed by `docs/deployment/hardened/nginx.hardened.conf`. The stock `cert-init` service generates a **self-signed** certificate when those files are absent (`docker/docker-compose.yml`), so replacing them is mandatory in a hardened deployment.
2. **Use the reference config.** `nginx.hardened.conf` redirects port 80 to HTTPS, enables TLS 1.2/1.3, disables session tickets, and sets HSTS `max-age=31536000; includeSubDomains` (enable `preload` only after validation), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and a CSP whose `connect-src` is rendered from `PLEXICHAT_CONNECT_SRC`. It proxies `/api/`, `/docs`, `/openapi.json`, `/redoc`, `/admin`, and `/gateway` to `backend:8000`.
3. **Forward headers only from trusted peers.** The template sets `Host`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto`. Keep `api.trusted_proxies` in the overlay limited to the proxy's IP/CIDR; otherwise clients can spoof their address or scheme.
4. **Backend TLS is off by default.** `tls.enabled: false` and `tls.auto_generate_self_signed: false` are the defaults (`src/config_defaults.py`). If you instead terminate TLS in the backend, set `tls.enabled: true` with managed `tls.cert_path`/`tls.key_path` and review the proxy topology; `src/server/lifecycle.py` and `src/core/tls/__init__.py` read those keys.
5. **Gateway and probes.** Clients open `wss://<host>/gateway`; the gateway is top-level, not under `/api/v1` and not `/ws` (`src/api/websocket/README.md`). The nginx template passes `Upgrade`/`Connection` and uses 3600-second read/send timeouts. Readiness is `GET /api/v1/ready`; health is `GET /api/v1/health`, with a root `/health` alias.

## 3. Strict origins, hosts, and CORS

1. **API CORS:** set `api.cors_origins` to exact `https://` origins. `src/api/config.py` drops non-string entries, refuses `"*"` unless `allow_wildcard_cors: true`, and refuses wildcard-plus-credentials; wildcard methods/headers are replaced with safe defaults. Do not leave the list empty: an empty list is replaced by a built-in public `plexichat.com` fallback in that same module.
2. **WebSocket origins:** set `websocket.allowed_origins` to the same origins. `src/api/websocket/handshake.py` prefers this explicit list, otherwise reuses API CORS origins, never treats `"*"` as allow-all, and fails closed when no allowlist is configured. A browser `Origin` that is not in the allowlist is rejected.
3. **Admin origins/hosts:** keep `admin_ui.allowed_origins: []` unless a reviewed cross-origin admin flow requires otherwise. Keep `admin_ui.host_restriction.enabled: true` with loopback plus only the explicit management proxy/jump-host addresses. Do not expose `/admin` publicly.
4. **Docs:** `docs.enabled` controls whether the docs router is mounted (`src/bootstrap/app.py`); the overlay disables it. `api.docs_url`/`redoc_url`/`openapi_url` control the OpenAPI endpoints. The config key `docs.security.require_auth` exists (`src/api/routes/docs/config.py`) but no committed runtime gate enforcing it was found, so do **not** rely on it as an access control: disable docs or restrict them at the edge.

## 4. Admin restricted to loopback / allowlist

This section builds on [Admin hardening](../admin-hardening.md) and the gates in `src/api/routes/admin/utils.py` and `src/core/admin/permissions.py`.

1. **Application layer:** `admin_ui.host_restriction` is enforced on admin routes. The gate also rejects a request whose observed client IP looks loopback while the direct TCP peer is neither loopback nor in `api.trusted_proxies` (anti-spoof check). If the licensing module cannot be imported, admin access is denied (403) rather than allowed.
2. **Edge layer (defense in depth):** uncomment the `geo $admin_allowed` hook in `nginx.hardened.conf` and set your management CIDRs, or restrict `/admin` at the ingress/VPN layer. Keep it off the public internet.
3. **AuthN/AuthZ:** admin routes use opaque sessions and explicit `require_admin_permission(request, scope)` checks (for example `admin.audit.read`, `admin.approvals`, `admin.edit`); wildcard permissions are rejected. Defaults already set `admin_ui.require_otp: true` and `force_password_change_first_login: true`; the overlay makes them explicit.
4. **Destructive actions:** `admin_ui.approval_workflows` gates actions in `APPROVAL_REQUIRED_ACTIONS` (`users.force_purge`, `users.delete`, `servers.delete`, and others). `require_approved_request()` consumes an approved request atomically and binds it to action, target, and actor; database failure returns 503 and missing approval returns 403 (fail closed). The default `single_admin_bypass: true` lets a lone admin act without approval, so set it to `false` when you operate more than one admin.
5. **Limits:** keep `admin_ui.rate_limit` and global `rate_limiting.enabled: true`. Note that the shipped defaults are `rate_limiting.admin_bypass: true` and `internal_bypass: true`; the overlay sets both to `false` so admin traffic is not exempt.

## 5. ClamAV required and tuned

1. **Enable scanning.** `media.scanner_enabled` defaults to `False` (`src/config_defaults.py`); the hardened compose override sets `SCANNER_ENABLED=true`, and `src/server/config_loader.py` maps `SCANNER_ENABLED`/`SCANNER_HOST`/`SCANNER_PORT` onto `media.*`. The example overlay also sets these explicitly. Point `SCANNER_HOST` at `clamav` on the Compose network or at your approved scanner.
2. **Fail closed while enabled.** `src/core/media/_scanning.py` records `scan_status=ERROR` when the scanner is missing or unreachable, and `src/api/media_serving.py` serves a file only when its status is `clean` or `skipped`. With scanning enabled, an outage therefore blocks files rather than serving them unscanned; infected files are soft-deleted and removed from referencing messages.
3. **Keep signatures fresh.** The stock stack runs `clamav` alongside `clamav-unofficial-sigs` (two-hour update cadence) with a shared signature volume and a `PING`/`PONG` healthcheck. Monitor freshness and scan errors; treat scan `ERROR` rows as incidents.
4. **Tune limits.** The hardened override sets `StreamMaxLength`, `MaxScanSize`, and `MaxFileSize` to `100M` and `MaxScanTime` to `120000` (the stock Compose values are `600M`/`300000`). Align these with `media.size_limits`, `api.max_request_body_size` (10 MB default in `src/api/config.py`), and nginx `client_max_body_size` (10m in the reference config). ClamAV's signature database is a notable RAM baseline; see [Load testing and capacity](load-testing.md).

## 6. Least-privilege credentials and network segmentation

1. **PostgreSQL:** use a dedicated application role (not superuser) owning only the application database/schema. Compose fails fast if `POSTGRES_PASSWORD` is unset (`docker/docker-compose.yml`); set `POSTGRES_SSLMODE=require` as a minimum and prefer `verify-full` with CA material when the database is not on a fully trusted network. `database.postgres.*` is env-interpolated with a `prefer` sslmode default in `src/config_defaults.py`, and `src/server/config_loader.py` applies `POSTGRES_*` overrides.
2. **Valkey:** `VALKEY_PASSWORD` is mandatory: the Compose command starts `redis-server --requirepass` with a fail-fast substitution. Keep Valkey internal-only. `valkey.ssl` is a config key, but there is no `VALKEY_SSL` override in `src/server/config_loader.py`; enable TLS by editing the config file, not by exporting an unused variable. See [Valkey configuration](configuration/config-valkey.md).
3. **RustFS/S3:** create a bucket-scoped key for the application; never reuse console/admin credentials. Compose requires `S3_ACCESS_KEY`/`S3_SECRET_KEY`, keeps `RUSTFS_CORS_ALLOWED_ORIGINS` empty by default, and the hardened override removes published RustFS ports (services still `expose` 9000/9001 internally). Keep `media.storage_backend: s3` and `media.encrypt_at_rest: true`. Browser uploads should go through the authenticated backend, not a public bucket. See [Media configuration](configuration/config-media.md).
4. **Network:** only the `client` edge publishes `80`/`443`. The hardened override binds backend `8000` and UDP `30000-30100` to `127.0.0.1`; open the UDP range only if WebRTC is required. Database, Valkey, RustFS, and ClamAV stay on the internal Compose network. See [Docker production setup](docker/production-setup.md).

## 7. Audit, retention, and secrets

1. **Admin audit:** `admin_ui.audit` already defaults to `log_to_file: true`, `log_to_database: true`, `sensitive_actions_always_db: true`, and `retention_days: 365` (`src/config_defaults.py`); the overlay pins them. Forward logs to your SIEM and tune retention to policy.
2. **Hash-chained audit logs:** `authentication.account_deletion.audit_log` and the DSAR audit logs (`authentication.dsar.audit_log` / top-level `dsar.audit_log`) default to `hash_chain_enabled: true`, `backup_to_s3: true`, and `halt_on_invalid_audit: true` (`src/config_defaults_authentication.py`, `src/config_defaults.py`). Point backups at approved storage and define legal-hold and append-only/WORM handling.
3. **Backups:** the `backup` service requires `BACKUP_RESTIC_PASSWORD` and reads `BACKUP_SCHEDULE` plus `BACKUP_KEEP_DAILY/WEEKLY/MONTHLY/YEARLY` and optional `BACKUP_SECONDARY_REPO`/`BACKUP_SECONDARY_PASSWORD` from `.env` (`docker/docker-compose.yml`). Test restores and protect the encryption password separately.
4. **Secrets:** create `.env` with `umask 077` and keep it `chmod 600`; the Compose supply-chain policy requires this and forbids committing it. Generate every `CHANGE_ME_*` value with a CSPRNG (for example `openssl rand -base64 32`). Protect `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, and `PLEXICHAT_MEDIA_KEY`; losing key material or the `/home/plexichat/.plexichat` volume makes encrypted data unrecoverable. Prefer a secret manager over flat files and rotate on a schedule and after incidents.
5. **Registration caveat:** `.env.hardened.example` sets `ALLOW_REGISTRATION=false`, but no consumer of that environment variable exists in the committed `src/` tree; the config key is `authentication.accounts.allow_registration` (default `true`). Verify registration is closed in your build rather than assuming the env line is effective.

## 8. Fail-closed behavior you can rely on

* **Production boot aborts on insecure secrets.** `src/server/security_checks.py` flags placeholder `media.signing_key`, empty/placeholder `valkey.password` when Valkey is enabled, weak/placeholder `database.postgres.password` when Postgres is used, empty `voice.turn_secret` when TURN is configured, an auto-generated message key, and placeholder `PLEXICHAT_*_KEY` env values. It raises and aborts for a production deployment unless `PLEXICHAT_ALLOW_INSECURE_SECRETS=true` is set (an explicit, unsafe override; do not use it in real deployments). A boot counts as production when `application.environment: production`, or when running in a container with an environment other than development/dev/test/testing; CI and self-test contexts are excluded.
* **`NO_STRICT_CONFIG` is narrower than it looks.** It only controls whether the CLI exits when `server.validate_config()` fails (`src/cli/main.py`); it does not disable the boot-time secret checks above. Keep `NO_STRICT_CONFIG=false` as the hardened override does.
* **CORS and gateways:** wildcard CORS is refused (with or without credentials), malformed origins are dropped, and a WebSocket handshake with an unlisted origin is rejected (`src/api/config.py`, `src/api/websocket/handshake.py`).
* **Admin:** host allowlist, anti-spoof, explicit scopes, and single-use approvals all deny on error (`src/api/routes/admin/utils.py`).
* **Media and moderation:** only `clean`/`skipped` files are served; scanner errors block files (`src/api/media_serving.py`). `automod.fail_closed` defaults to `true`, so moderation errors block delivery (`src/core/automod/__init__.py`).

## 9. Capacity

Size from measured, workload-specific numbers, not estimates alone. See [Load testing and capacity](load-testing.md) for the `plexichat/.ci/tooling/loadtest/` scaffold (`login_load.py`, `ws_idle.py`, `msg_send.py`, `bench_primitives.py`, `docker_stats_sample.sh`) and how to find the capacity knee. On that page's reference host (~4 vCPUs, ~12 GB), component primitives measured roughly 555 ms per Argon2id verify and ~79 µs of crypto per 40-token message; derived estimates were ~1-2 login verifies/s, ~200-600 idle WebSocket connections, and ~30-100 responsive chat users for one backend process. Those are **estimates from primitives, not full-stack benchmarks**. The dominant drivers are Argon2 logins, one asyncio backend process by default, per-member permission fanout, encryption plus blind-index and write-time search indexing, and the Postgres/Valkey/RustFS/**ClamAV** memory baseline. Re-run the scenarios on your own hardened, non-production instance.

## 10. Operator runbook

1. **Prepare the host/network:** isolate the deployment network; allow inbound `80`/`443` to the edge only; restrict `/admin` to management networks; expose UDP `30000-30100` only if WebRTC is required.
2. **Pin and verify the supply chain:** set `BACKEND_VERSION` and `CLIENT_VERSION` to released tags/digests and verify SHA256 sidecars per the policy in `docker/docker-compose.yml`. Do not track an unverified `dev` compose.
3. **Create secrets and config:** `cp docs/deployment/hardened/.env.hardened.example .env && (umask 077; chmod 600 .env)`, fill every `CHANGE_ME_*` with CSPRNG values, and create `config/hardened.yaml` from the overlay above with your real origins, proxy CIDR, and a stable `media.signing_key`.
4. **Provision TLS:** mount real `fullchain.pem`/`privkey.pem` into the `certs` volume, replacing the self-signed certificate generated by `cert-init`; set the proxy's `server_name`/resolver/OCSP options for your CA.
5. **Start services:** from `plexichat/`, run `docker compose --project-directory . -f docker/docker-compose.yml -f docs/deployment/hardened/docker-compose.hardened.yml up -d`. Confirm `db`, `valkey`, `rustfs`, `clamav`, and `backend` become healthy; RustFS must have no published host ports.
6. **Validate and migrate:** run `docker compose --project-directory . -f docker/docker-compose.yml -f docs/deployment/hardened/docker-compose.hardened.yml exec backend python main.py pre-flight` to validate config and module initialization. Migrations auto-apply by default; to preview explicitly use `docker compose --project-directory . -f docker/docker-compose.yml -f docs/deployment/hardened/docker-compose.hardened.yml exec backend python main.py migrate-db --dry-run`, then apply with `docker compose --project-directory . -f docker/docker-compose.yml -f docs/deployment/hardened/docker-compose.hardened.yml exec backend python main.py migrate-db` (see the [deployment index](index.md)).
7. **Validate controls:** run the checklist below before allowing users.
8. **Operate:** forward audit logs to the SIEM, verify the backup schedule and a restore test, back up key material, and run the load-test scaffold against a non-production-equivalent instance.

## 11. Validation checklist

```bash
# Readiness and health through the TLS edge
curl -fsS https://<host>/api/v1/ready
curl -fsS https://<host>/api/v1/health

# TLS/HSTS and security headers
curl -sSI https://<host>/ | grep -i 'strict-transport-security\|x-content-type-options'

# HTTP must redirect to HTTPS
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' http://<host>/

# An unlisted origin must not get an echo of Access-Control-Allow-Origin
curl -sS -H 'Origin: https://evil.example' -o /dev/null -D - \
  https://<host>/api/v1/version | grep -i 'access-control-allow-origin' || echo 'no CORS echo (expected)'

# Admin must be unreachable from an unapproved source (expect 403)
curl -sS -o /dev/null -w '%{http_code}\n' https://<host>/admin

# Config/module validation inside the backend container
docker compose --project-directory . -f docker/docker-compose.yml -f docs/deployment/hardened/docker-compose.hardened.yml exec backend python main.py pre-flight
```

Also confirm that: `/gateway` completes a WebSocket upgrade; a benign upload ends with `scan_status=clean` while an EICAR test file is blocked; docs/OpenAPI are unavailable if disabled; and the effective merged `api.cors_origins`, `websocket.allowed_origins`, and `admin_ui.host_restriction.allowed_hosts` match the overlay. Runtime integration and load tests are **not** performed by writing this profile: each operator must run them in their own environment.

## Related documentation

* [Deployment index](index.md)
* [Admin hardening](../admin-hardening.md)
* [Security best practices](../security.md)
* [Configuration overview](../configuration.md)
* [Database configuration](configuration/config-database.md)
* [Rate limiting configuration](configuration/config-rate-limiting.md)
* [WebSocket configuration](configuration/config-websocket.md)
* [Load testing and capacity](load-testing.md)
