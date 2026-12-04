# System and utility API routes

This page documents the Plexichat system surface: API metadata, health and readiness probes, version negotiation, server status, capability discovery, server configuration constants, authenticated admin system views, human-facing help pages, and QR generation.

Everything below describes the behavior of the committed backend code (`src/api/app.py`, `src/api/routes/`). All paths are relative to `http://localhost:8000` in development; the production base URL is `https://api.plexichat.com`. The default API prefix is `/api/v1` (`api.api_prefix` in `src/config_defaults.py`), so a path written as `/health` below is served at `/api/v1/health` unless explicitly noted.

For conventions shared by every endpoint (error envelope, pagination, rate limits), start with the [API overview](README.md) and [API index](index.md).

## Endpoints at a glance

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `GET` | `/` | No | API root metadata (app root, not under `/api/v1`) |
| `GET` | `/health` | No | Deep health check with advisory diagnostics (also at app root) |
| `GET` | `/ready` | No | Minimal readiness/liveness probe |
| `GET` | `/version` | No | Server version and minimum supported client version |
| `POST` | `/version/negotiate` | No | Client/server version compatibility check |
| `GET` | `/status` | No | Operational state, uptime, and maintenance notice |
| `GET` | `/capabilities` | No | Public server configuration constants and feature flags |
| `GET` | `/capabilities/artifacts` | Yes | Per-feature artifact availability (launcher view) |
| `GET` | `/admin/capabilities` | Admin, `config.read` | Raw capability catalog plus summary |
| `GET` | `/admin/database/pool-health` | Admin, `admin.database.read` | Database pool health |
| `GET` | `/admin/database/migrations/status` | Admin, `maintenance` | Migration status |
| `GET` | `/admin/database/migrations/integrity` | Admin, `maintenance` | Migration checksum integrity |
| `POST` | `/admin/database/migrations/apply-all` | Admin, `admin.migrations.execute` + `maintenance` | Apply all pending migrations (gated) |
| `POST` | `/admin/database/migrations/apply/{version}` | Admin, `admin.migrations.execute` + `maintenance` | Apply one migration (gated) |
| `POST` | `/admin/database/migrations/rollback/{version}` | Admin, `admin.migrations.execute` + `maintenance` | Roll back one migration (gated) |
| `POST` | `/admin/search/reindex` | Admin, `admin.data.reindex` + `maintenance` | Full/incremental reindex (gated) |
| `POST` | `/admin/search/reindex/standalone` | Admin, `admin.data.reindex` + `maintenance` | Background reindex (gated) |
| `GET` | `/admin/search/reindex/status` | Admin, `admin.data.reindex` | Reindex progress |
| `POST` | `/admin/search/reindex/cancel` | Admin, `admin.data.reindex` | Cancel a running reindex |
| `GET` | `/help/security-logout` | No | HTML help page for forced logouts |
| `GET` | `/help/access-blocked` | No | HTML help page for IP blocks |
| `GET` | `/robots.txt` | No | Robots file (under `/api/v1`, excluded from OpenAPI) |
| `GET` | `/qr` | No | Generate a QR code image |

## Authentication and scopes

Routes marked **No** above are registered without an authentication dependency and are served through the public path set enforced by `AuthenticationMiddleware` (`src/api/middleware/authentication.py`). They can be called with no `Authorization` header.

Routes marked **Yes** use `Depends(get_current_user)` (`src/api/middleware/authentication.py`). Supply a user session token as `Authorization: Bearer <token>`. A missing or invalid credential yields `401`; a locked, frozen-for-deletion, or forced-username-change account yields `403` even with a valid token. When the server enforces an API access token (`auth.is_api_access_token_required()`), the middleware additionally requires `X-API-Access-Token` on non-public API paths — `GET /capabilities` reports that requirement as `access_token_required`. See [Authentication](authentication.md) for the login and token flows.

Admin routes require an **admin session token** in `Authorization: Bearer <token>`; `get_admin_from_token` validates it with `admin.validate_session` (`src/api/routes/admin/utils.py`). Every admin route also passes `check_host_restriction`, which by default only allows loopback peers (`127.0.0.1`, `localhost`, `::1`) and honors `admin_ui.host_restriction.allowed_hosts`. Permission checks use `require_admin_permission(request, scope)`: `401` for a bad/expired token, `403` for insufficient permissions, `500` when the database is unavailable, and `404` when `admin_ui.enabled` is false. The built-in scope catalog lives in `src/core/admin/permissions.py` and is summarized in [RBAC](../admin/rbac.md).

Destructive maintenance operations add three more gates on top of the action scope: the elevated `maintenance` scope, a single-use approved request created via `POST /admin/approvals/request` (`require_approved_request`), and an exact confirmation phrase (`require_destructive_confirmation`). Dry runs (`?dry_run=true` or `force: false`) skip the phrase but not the scopes or approval. Confirmation phrases are `APPLY MIGRATION`, `APPLY ALL MIGRATIONS`, `ROLLBACK MIGRATION`, and `REBUILD SEARCH INDEX`.

OAuth scopes (`identify`, `guilds`, `messages.read`, …) are a separate, third-party-client concept and do not gate these routes; see [OAuth scopes](../oauth-scopes.md).

## Root

```
GET /
```

Mounted at the application root by `src/api/app.py` (not under `/api/v1`). Returns process-level metadata.

**Response** `200 OK`

```json
{
  "name": "Plexichat API",
  "version": "1.0.0a241",
  "docs": "/docs",
  "api": "/api/v1",
  "api_docs": "/docs/api"
}
```

`name`, `version`, `docs`, and `api` come from the `api` config section (`title`, `version`, `docs_url`, `api_prefix`). `api_docs` is included only when docs are enabled (`docs.enabled`, default `true`; path `docs.path`, default `/docs/api`). An unexpected failure returns `500`.

## Health and readiness

### Deep health check

```
GET /api/v1/health
GET /health
```

The second form is a root-level alias registered in `src/api/app.py` that calls the same handler. It checks API health and returns advisory diagnostics (`src/api/routes/health.py`). `status` and `version` are the stable contract; every optional subsystem metric is wrapped in its own `try/except` and logged at `DEBUG`, so a failure in one advisory block yields `null` for that field rather than taking the endpoint down. Responses carry `Cache-Control: no-store`.

**Response** `200 OK` (`HealthResponse`)

```json
{
  "status": "healthy",
  "version": "1.0.0a241",
  "events_metrics": {
    "dropped_events": 0,
    "evicted_subscribers": 0,
    "cross_worker_drops": 0,
    "subscribers": 12,
    "critical_subscribers": 2,
    "queue": {"qsize": 0, "maxsize": 1000}
  },
  "is_queue_recreate_pending": false,
  "cross_worker_listener": {
    "enabled": true,
    "status": "connected",
    "running": true,
    "poll_count": 42,
    "backoff_sec": 0,
    "worker_id": "…"
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `status` | string | Always `healthy` when the endpoint is reachable. |
| `version` | string | `utils.version.current_string()`; falls back to `unknown` on a `RuntimeError`. |
| `events_metrics` | object? | `event_manager.get_loss_metrics()`: `dropped_events`, `evicted_subscribers`, `cross_worker_drops`, `subscribers`, `critical_subscribers`, and `queue` (`null` before the async dispatch queue is initialised). |
| `is_queue_recreate_pending` | boolean? | Whether the dispatch queue needs recreation after a reload. |
| `cross_worker_listener` | object? | `cross_worker_listener_status()`. Returns `{"enabled": false}` when Valkey is disabled; otherwise includes `status`, `backoff_sec`, `poll_count`, `running`, `worker_id`, `dedupe`, and `tuning`. |

Any of the three optional fields may be `null` during cold boot or when the relevant subsystem is unavailable. Only a failure of the endpoint itself produces `500 Internal server error`.

### Readiness probe

```
GET /api/v1/ready
```

A minimal liveness signal for load balancers and orchestrators (`src/api/routes/health.py`). It returns a pre-serialized body as soon as the HTTP server is bound and performs no database, Valkey, or filesystem checks. Responses carry `Cache-Control: no-store`.

**Response** `200 OK`

```json
{"status": "ready"}
```

Use `/ready` for routing decisions and `/health` for diagnostics.

## Version and status

### Get server version

```
GET /api/v1/version
```

Returns the current server version and the minimum supported client version (`src/api/routes/version.py`, response schema `src/api/schemas/version.py`). The payload is memoized in-process for the life of the server process (`_cached_server_version`); it is rebuilt on restart, not on a timer.

**Response** `200 OK` (`ServerVersionResponse`)

```json
{
  "version": {
    "release": [1, 0, 0],
    "pre": ["a", 239],
    "post": null,
    "dev": null,
    "local": null,
    "string": "1.0.0a241"
  },
  "min_supported_version": {
    "release": [1, 0, 0],
    "pre": ["a", 100],
    "post": null,
    "dev": null,
    "local": null,
    "string": "1.0.0a100"
  },
  "api_version": "v1"
}
```

Each version object follows PEP 440 (`release`, `pre`, `post`, `dev`, `local`, canonical `string`). `min_supported_version` may be `null`; `api_version` is the configured prefix name (`v1`). An unexpected failure returns `500`. See [Versioning and updates](../deployment/versioning.md) for release policy.

### Negotiate version

```
POST /api/v1/version/negotiate
```

Checks whether a client version is compatible with the server (`src/api/routes/version.py`). This is a public, pre-auth handshake.

**Request body** (`VersionNegotiateRequest`)

```json
{
  "client_version": "1.0.0a125",
  "supported_versions": ["1.0.0a125"]
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `client_version` | string | Yes | Non-empty, at most 128 characters; parsed with `utils.version.parse`. Control characters are stripped before use. |
| `supported_versions` | string[] | No | Up to 16 version strings of at most 128 characters each. |

**Compatibility logic**

1. A `client_version` longer than 128 characters is rejected with `400` (no value echoed).
2. A value that cannot be parsed is rejected with `400 INVALID_VERSION_FORMAT`, echoing the sanitized value.
3. A client below the server's minimum supported version is incompatible: `update_required` is `true` and the route returns `426 VERSION_OUTDATED`.
4. A compatible client older than the running server gets `update_recommended: true`.
5. Otherwise the client is fully compatible and the message is `Client version is compatible.`

**Success response** `200 OK` (`VersionNegotiateResponse`)

```json
{
  "compatible": true,
  "server_version": {"release": [1, 0, 0], "pre": ["a", 239], "post": null, "dev": null, "local": null, "string": "1.0.0a241"},
  "client_version": {"release": [1, 0, 0], "pre": ["a", 125], "post": null, "dev": null, "local": null, "string": "1.0.0a125"},
  "min_supported_version": {"release": [1, 0, 0], "pre": ["a", 100], "post": null, "dev": null, "local": null, "string": "1.0.0a100"},
  "update_required": false,
  "update_recommended": true,
  "update_url": null,
  "message": "A newer version (1.0.0a241) is available. Consider updating for the latest features and fixes."
}
```

`update_url` reflects configured `versioning.update_url` (default `null`, set internally by `set_update_url`).

**Error responses** all use the `{"error": {"code": …, "message": …}}` shape described in [Errors](../errors.md):

| Status | Code | Condition |
|--------|------|-----------|
| `400` | `INVALID_VERSION_FORMAT` | `client_version` is longer than 128 characters or cannot be parsed. |
| `426` | `VERSION_OUTDATED` | Client is below the minimum supported version. The `error` object includes `message`, `client_version`, `min_version`, `server_version`, and `update_url`. |
| `500` | `INTERNAL_SERVER_ERROR` | Unexpected failure; internal detail is logged, not returned. |

### Get server status

```
GET /api/v1/status
```

Returns operational state, version, uptime, and any maintenance announcement (`src/api/routes/version.py`). The response is built directly from in-process state on each request (no cache), so `uptime_seconds` is accurate. Recommended polling is every 60 seconds normally and every 5 seconds while `state` is not `running`.

**Response** `200 OK` (`ServerStatusResponse`)

```json
{
  "state": "running",
  "version": {"release": [1, 0, 0], "pre": ["a", 239], "post": null, "dev": null, "local": null, "string": "1.0.0a241"},
  "uptime_seconds": 86400,
  "maintenance_message": null,
  "estimated_downtime_seconds": null,
  "restart_at": null
}
```

| Field | Type | Description |
|-------|------|-------------|
| `state` | string | One of `running`, `maintenance`, `shutting_down`, `restarting` (`ServerState`). Updated internally via `set_server_state`. |
| `version` | object | Current server version (same shape as above). |
| `uptime_seconds` | integer? | Seconds since process start. |
| `maintenance_message` | string? | Human-readable maintenance notice. |
| `estimated_downtime_seconds` | integer? | Estimated downtime when not running normally. |
| `restart_at` | string? | ISO timestamp of a scheduled restart. |

An unexpected failure returns `500`.

## Server capabilities and configuration

### Public server capabilities

```
GET /api/v1/capabilities
```

Returns public, process-wide configuration constants used to render the web client (`src/api/routes/config.py`, schema `src/api/schemas/config.py`). The finished snapshot is cached in-process for 30 seconds. The `access_token_required` flag fails closed: if the authoritative check cannot be resolved, the response reports `true` and is not cached, so the next poll retries.

**Response** `200 OK` (`ServerCapabilitiesResponse`)

```json
{
  "avatars": {
    "default_colors": ["#e94560", "#4ade80", "#fbbf24", "#60a5fa", "#a78bfa", "#f472b6"],
    "max_size": 512,
    "max_file_size": 5242880,
    "allowed_types": ["image/jpeg", "image/png", "image/gif", "image/webp"]
  },
  "access_token_required": false,
  "server_version": "1.0.0a241",
  "passkey_enabled": false,
  "oauth_providers": {"github": false, "google": false},
  "age_gate_mode": "none"
}
```

`oauth_providers` maps each configured provider name to whether it actually has a `client_id`. `age_gate_mode` is `none`, `checkbox`, or `dob`. An unexpected failure returns `500`. Configuration keys are documented in [Configuration](../configuration.md).

### Artifact feature capabilities

```
GET /api/v1/capabilities/artifacts
```

Returns the availability state of every artifact/feature for the current user so clients can show notices instead of hardcoding feature flags (`src/api/routes/capabilities.py`, core logic in `src/core/artifacts/capabilities.py`). **Requires** `Authorization: Bearer <token>` (`Depends(get_current_user)`); see [Authentication](authentication.md).

Optional query parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `feature` | string | Return only this feature (max 128 characters). |
| `state` | string | Return only features in this state: `available`, `evaluation`, `disabled_by_config`, `disabled_by_license`, `dependency_missing`, `misconfigured`. An invalid enum value is rejected by FastAPI before the handler runs. |

Unknown values or invalid filters produce an empty object `{}`. The catalog is evaluated at most once every 5 seconds and `details` are scrubbed to launcher-safe scalars; admins needing raw diagnostics use `GET /admin/capabilities` below.

**Response** `200 OK` — a map of feature name to a capability object:

```json
{
  "artifacts": {
    "feature": "artifacts",
    "state": "available",
    "message": "Artifacts are enabled.",
    "details": {"enabled": true}
  },
  "voice_transcription": {
    "feature": "voice_transcription",
    "state": "disabled_by_license",
    "message": "Voice transcription requires a license that enables the 'voice_transcription' feature.",
    "details": {"licensed_feature": "voice_transcription"}
  }
}
```

The catalog covers `artifacts`, `artifacts_whiteboard`, `voice_transcription`, `voice_recording`, `plexiscribe`, `plexiscript`, `plexiboard`, `plexistash`, and `plexisum`. `available` and `evaluation` are the states that permit use; all others are unavailable. See [Artifacts](../features/artifacts.md) and [features](features.md).

| Status | Condition |
|--------|-----------|
| `401` | Missing or invalid token. |
| `400` | `state` is not a declared enum value (request-validation failures are normalized to `400`, never `422`). |
| `500` | Failed to compute capabilities; details are logged, not returned. |

## Admin system views and maintenance

These routes are mounted under the configurable admin prefix (`admin_ui.path`, default `/admin`) on top of `/api/v1` (`src/api/routes/admin/`). They all enforce host restriction plus the indicated admin scope; see [Authentication and scopes](#authentication-and-scopes) and the full catalog in [Admin API](admin.md).

### Raw capability catalog

```
GET /api/v1/admin/capabilities
```

Gated by `config.read` and host restriction. Unlike the launcher view, `details` are intentionally raw (for example, the transcription `provider`). The response is a bounded snapshot cached for 5 seconds, with a summary count by state:

```json
{
  "capabilities": {
    "artifacts": {"feature": "artifacts", "state": "available", "message": "Artifacts are enabled.", "details": {"enabled": true}}
  },
  "summary": {
    "total": 2,
    "available_count": 1,
    "unavailable_count": 1,
    "available": ["artifacts"],
    "unavailable": ["voice_transcription"],
    "by_state": {"available": ["artifacts"], "evaluation": [], "disabled_by_config": [], "disabled_by_license": ["voice_transcription"], "dependency_missing": [], "misconfigured": []}
  }
}
```

### Database and migration maintenance

| Route | Scope(s) | Behavior |
|-------|----------|----------|
| `GET /admin/database/pool-health` | `admin.database.read` | Returns `db.get_pool_stats()` (active/idle/total connections and internal locators). |
| `GET /admin/database/migrations/status` | `maintenance` | Applied, pending, and failed migrations. |
| `GET /admin/database/migrations/integrity` | `maintenance` | Checksum validation of applied migrations. |
| `POST /admin/database/migrations/apply-all?dry_run=true` | `admin.migrations.execute` + `maintenance` | Apply all pending migrations (or simulate). Real runs additionally require approval and `confirmation=APPLY ALL MIGRATIONS`. |
| `POST /admin/database/migrations/apply/{version}?dry_run=true` | `admin.migrations.execute` + `maintenance` | Apply one migration; `version` must be exactly three digits (e.g. `001`). Real runs require approval and `confirmation=APPLY MIGRATION`. |
| `POST /admin/database/migrations/rollback/{version}` | `admin.migrations.execute` + `maintenance` | Roll back one migration; requires approval and `confirmation=ROLLBACK MIGRATION`. |

```bash
curl -X POST 'http://localhost:8000/api/v1/admin/database/migrations/apply/001?dry_run=true' \
  -H 'Authorization: Bearer <admin-session-token>'
```

Migration state changes run in a thread pool so they do not block the event loop. See [Admin operations](../admin/operations.md) for procedures.

### Search reindex

| Route | Scope(s) | Behavior |
|-------|----------|----------|
| `POST /admin/search/reindex` | `admin.data.reindex` + `maintenance` | Inline incremental reindex; `force: true` performs a full rebuild. |
| `POST /admin/search/reindex/standalone` | `admin.data.reindex` + `maintenance` | Starts a background reindex; returns `status_url` and `cancel_url`. |
| `GET /admin/search/reindex/status` | `admin.data.reindex` | Progress: `in_progress`, `indexed_so_far`, `last_count`, `last_duration_ms`, `last_error`, `cancel_requested`. |
| `POST /admin/search/reindex/cancel` | `admin.data.reindex` | Requests cancellation at the next page boundary. |
| `POST /admin/search/reindex/conversation/{id}` | `admin.data.reindex` + `maintenance` | Rebuild one conversation; approval is bound to that conversation and the acting admin. |

A full rebuild (`force: true`) requires approval, the elevated `maintenance` scope, and `confirmation=REBUILD SEARCH INDEX`. Messages are decrypted in bounded pages, so plaintext never accumulates in memory.

```bash
curl -X POST 'http://localhost:8000/api/v1/admin/search/reindex/standalone' \
  -H 'Authorization: Bearer <admin-session-token>' \
  -H 'Content-Type: application/json' \
  -d '{"force": true, "confirmation": "REBUILD SEARCH INDEX"}'
```

## Help pages

These endpoints return HTML, not JSON, and are meant to be linked from clients rather than parsed as API data. They are public and send `X-Content-Type-Options: nosniff` and a restrictive content-security policy.

### Security logout help

```
GET /api/v1/help/security-logout
```

Explains forced-logout reasons (session invalidation by an administrator, logout from all devices, or a security-policy reset). **Response** `200 OK` with `text/html`. See [Security logout](../end-user/security-logout.md).

### Access blocked help

```
GET /api/v1/help/access-blocked
```

Explains IP blocks (terms violations, abuse detection, or a manual block). **Response** `200 OK` with `text/html`. See [Access blocked](../end-user/access-blocked.md).

### Robots file

```
GET /api/v1/robots.txt
```

Serves `text/plain`. The route is registered on the API router and excluded from the OpenAPI schema; it resolves the shipped `static/robots.txt` through a confinement helper and falls back to `User-agent: *\nDisallow: /\n` if the file is absent. It is **not** served at the app root — despite earlier documentation claiming otherwise, the committed route lives under `/api/v1`.

## QR code generation

```
GET /api/v1/qr
```

Generates a QR code image locally (`src/api/routes/qr.py`); no external service is used. The router is included only under `/api/v1`, so bare `/qr` is not a valid path. Generation runs in a thread pool so it does not block the event loop.

### Query parameters

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `data` | string | Yes | Content to encode; 1–1024 characters. |
| `size` | string | No | `WIDTHxHEIGHT`, default `200x200`, max 16 characters. Each axis is clamped to `10–1000`; a malformed value falls back to `200x200`. |
| `format` | string | No | `png` (default), `jpg`, or `jpeg`. Any other value returns `400 Unsupported format`. |

### Behavior and response

Successful responses are `image/png` or `image/jpeg` bytes with `Cache-Control: no-store` (a QR may encode a TOTP secret or one-time link). There is no wildcard CORS header; cross-origin access follows the configured origin allowlist via the response-policy middleware.

```bash
curl 'http://localhost:8000/api/v1/qr?data=hello&size=300x300&format=png' --output qr.png
```

| Status | Condition |
|--------|-----------|
| `400` | Missing/empty `data` or unsupported `format`. A malformed `size` falls back to `200x200` rather than erroring. |
| `503` | The `qrcode` dependency is not installed (`QR code dependency missing`). |
| `500` | Unexpected generation failure. |

## Client guidance

- Call `GET /version` and `POST /version/negotiate` before enabling features that depend on a minimum server version; honor `update_required` and `update_recommended`.
- Use `GET /capabilities` for public configuration flags and `GET /capabilities/artifacts` for per-feature availability. Do not hardcode artifact availability or OAuth provider buttons.
- Use `GET /status` and `GET /health` for diagnostics, and `GET /ready` for load-balancer health checks. Treat `/health` advisory fields as optional — they may be `null`.
- Treat help endpoints as supplemental UI; do not parse them as structured API data.
- Pass `data` (and optionally `size`/`format`) to `/qr`. Do not put secrets in a query string you do not want in server logs; responses are not cacheable.
- Admin system routes require an admin session token, an allowed host, and the documented scope; destructive maintenance adds approval and confirmation. See [RBAC](../admin/rbac.md).

## Related pages

- [API overview](README.md) and [API index](index.md)
- [Authentication](authentication.md) and [OAuth scopes](../oauth-scopes.md)
- [Admin API](admin.md) and [RBAC](../admin/rbac.md)
- [Artifacts](../features/artifacts.md) and [features](features.md)
- [Versioning and updates](../deployment/versioning.md) and [Configuration](../configuration.md)
- [Errors](../errors.md) and [Rate limits](../rate-limits.md)
