# Troubleshooting the web client and gateway

This guide diagnoses the Plexichat **web client** (the Vite build served by the backend) and the **WebSocket gateway** it connects to. It describes the committed backend behaviour; the owning source file is named beside each claim so you can verify it against your own build.

In the default deployment there is no separate client server. The static client is **off by default** (`static_client.enabled: false`), so a fresh backend answers `/` with the API root JSON (`200`) until either the built bundle is served by `StaticClientMiddleware` or a separate dev server/CDN is used. With the static client enabled (`serve: true`) but no bundle installed, `/` answers the `503` placeholder instead. See [Static client configuration](../deployment/configuration/config-static-client.md), [Static client feature](../features/static-client.md), and the [static client module README](../../src/static_client/README.md).

## Triage at a glance

| Symptom | First check | Section |
|---|---|---|
| `503` page saying the web client is not installed | Static-client install directory and `current_version` | [Static client problems](#static-client-problems) |
| `Failed to fetch` in the console | Backend reachability, CORS, TLS | [Check the backend first](#check-the-backend-first) |
| `401` on every API call | Token/session validity and account state | [Authentication and session errors](#authentication-and-session-errors) |
| `401`/`403` only on browser writes | Cookie-auth CSRF gate | [CORS and CSRF](#cors-and-csrf) |
| `429` responses | `Retry-After`, then back off | [Rate limits](#rate-limits) |
| Socket closes with `4xxx` | Close code and resumability | [Gateway close codes](#gateway-close-codes) |
| Handshake rejected with `1008` / `1013` | Origin allowlist, per-IP flood budget | [Gateway handshake](#gateway-handshake) |
| `/health` slow or `500` | Database, Valkey, workers | [Check the backend first](#check-the-backend-first) |

## Check the backend first

Rule out the server before touching the browser. Defaults are `server.host: 127.0.0.1`, `server.port: 8000`, overridable with `--host` / `--port` or `PORT` ([`src/config_defaults.py`](../../src/config_defaults.py)).

```bash
BASE=http://127.0.0.1:8000   # change to your backend origin

curl -i "$BASE/api/v1/ready"    # liveness
curl -i "$BASE/health"          # root-level health alias (src/api/app.py)
curl -i "$BASE/api/v1/health"   # status/version + advisory metrics
curl -i "$BASE/api/v1/status"   # state, uptime, maintenance message
```

*   `/api/v1/ready` is the orchestrator probe. It returns `{"status":"ready"}` with `200` (or `503` with `{"status":"draining"}` while the worker drains) and `Cache-Control: no-store`, and performs **no** database, Valkey, or filesystem work ([`src/api/routes/health.py`](../../src/api/routes/health.py)).
*   `/api/v1/health` (and the root `/health` alias in [`src/api/app.py`](../../src/api/app.py)) returns `status` and `version` as the stable contract. It also returns `events_metrics` (dropped events, subscribers, queue size/max), `is_queue_recreate_pending`, `cross_worker_listener`, and `config_sha` when available. Those extras are **advisory**: each is wrapped in its own `try/except`, failures are logged at DEBUG, and `status: "healthy"` is preserved ([`src/api/routes/health.py`](../../src/api/routes/health.py)). A failure of the endpoint itself is `500`.
*   `/api/v1/status` returns `state`, `version`, `uptime_seconds`, `maintenance_message`, `estimated_downtime_seconds`, and `restart_at`. Clients are expected to poll every 60 seconds normally and every 5 seconds while `state` is not `running` ([`src/api/routes/version.py`](../../src/api/routes/version.py)).

If `/api/v1/ready` answers but the client still fails, the fault is in the bundle, CORS/CSRF, the gateway, or the network path. If `/api/v1/health` returns `500`, fix the server first. See also [Docker troubleshooting](../deployment/docker/troubleshooting.md) and [Admin troubleshooting](../admin/troubleshooting.md).

## Static client problems

```bash
curl -i "$BASE/"           # 200 (index.html or API root JSON), 503 placeholder, or 429
curl -i "$BASE/config.js"  # window.PLEXICHAT_CONFIG = { serverUrl: "...", ... }
```

The middleware fetches `dist.zip` from the GitLab Releases API, verifies SHA-256 (`git_lab.require_sha256: true`), unpacks it under `install_dir` (default `~/.plexichat/client/<version>`), tracks the active version in a `current_version` pointer, and serves files with ETag / `304` / `Range`, SPA fallback, security headers, and a per-request `/config.js` ([`src/static_client/README.md`](../../src/static_client/README.md), [`src/static_client/router.py`](../../src/static_client/router.py)).

*   **`503` with "The web client is not installed yet".** No usable install directory or `current_version` was found. The placeholder sets `Retry-After: 30`. Enable `static_client.enabled: true` and `serve: true`, or install a release and create the pointer. The exact advice is in `_send_placeholder()` ([`src/static_client/router.py`](../../src/static_client/router.py)).
*   **`429` on HTML.** The HTML tier is 300 requests / 60 s with burst 60 and **fails closed** — if the limiter cannot answer, the request is denied. The asset tier is 1200 / 60 s with burst 120 and **fails open** ([`src/static_client/router.py`](../../src/static_client/router.py), [`src/static_client/config.py`](../../src/static_client/config.py)). Honour `Retry-After` and check rate-limiter configuration.
*   **Wrong API/gateway host in the browser.** `/config.js` is generated per request. `serverUrl` resolves in this order: `static_client.config_injection.public_server_url` (or the `PLEXICHAT_PUBLIC_SERVER_URL` environment variable), then the request `Origin`, then the request `Host` plus scheme, then the manager's detected origin. If there is no active version, `/config.js` returns `404`. Fix the setting rather than editing a bundled file ([`src/static_client/router.py`](../../src/static_client/router.py), [`src/static_client/config.py`](../../src/static_client/config.py)).
*   **Stale UI after an upgrade.** Hashed assets are served with `Cache-Control: public, max-age=31536000, immutable`; HTML uses `no-store, max-age=0`; other files use `public, max-age=300` (except `/config.js`, which uses the HTML policy). A hard reload or clearing site data for the origin is the correct remedy — do not hand-delete hashed files.
*   **Deep links.** Prefixes in `static_client.spa_routes` (such as `/app`) fall back to their configured HTML file. Paths under `/api/`, `/admin`, `/docs`, `/gateway`, `/health`, `/status`, `/static`, `/public`, `/openapi.json`, and `/redoc` are explicitly excluded from SPA fallback ([`src/static_client/router.py`](../../src/static_client/router.py)). An HTML shell or `404` on an API path means a proxy rewrote the path before it reached the backend.
*   **Invites.** `/invite/CODE` is redirected with `302` to `/app.html?invite=CODE` when `invite_redirect` is enabled ([`src/static_client/router.py`](../../src/static_client/router.py)).
*   **Cross-origin asset reads.** Served static responses deliberately emit **no** `Access-Control-Allow-Origin` header ([`src/static_client/router.py`](../../src/static_client/router.py)).

## Diagnose in the browser

Open Developer Tools with `F12`, or `Ctrl+Shift+I` (Windows/Linux) / `Cmd+Option+I` (macOS). In Safari, enable the Develop menu under **Safari → Preferences → Advanced** first.

*   **Console:** red entries stop execution. Look for CORS failures, `401`/`403`/`429` fetch responses, and gateway close codes.
*   **Network:** filter failed requests and inspect URL, method, headers, status, and body. Filter by `WS` to see the gateway; a successful upgrade is `101`, and frames appear in the **Messages** sub-tab.
*   **Performance / Memory:** record a timeline while reproducing a slow action, and compare two heap snapshots for retained objects.

Two probes you can paste into the console:

```javascript
// 1. Log the exact URL and options a request uses
const originalFetch = window.fetch;
window.fetch = (...args) => { console.log("fetch:", args[0], args[1]); return originalFetch.apply(this, args); };

// 2. Probe the gateway: a bare socket is accepted, then closed with a policy code
const ws = new WebSocket("ws://127.0.0.1:8000/gateway");
ws.onopen = () => console.log("gateway open");
ws.onclose = (e) => console.log("gateway closed:", e.code, e.reason);
ws.onmessage = (e) => console.log("frame:", e.data);
```

A `1008` or `1013` close means the handshake was rejected before authentication ([Gateway handshake](#gateway-handshake)). A `4xxx` close after `HELLO` is a protocol or auth problem ([Gateway close codes](#gateway-close-codes)).

If the issue disappears in a private window, suspect cached site data; if it disappears in another browser, suspect an extension; if it fails everywhere, return to [backend health](#check-the-backend-first).

## Gateway connection and close codes

The gateway is mounted at `/gateway` ([`src/api/websocket/gateway.py`](../../src/api/websocket/gateway.py)). For the full frame walkthrough see [Gateway connection](../websocket/connection.md).

### Gateway handshake

Before the ASGI upgrade is accepted, `validate_handshake()` enforces ([`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py)):

*   **Origin allowlist.** An explicit `websocket.allowed_origins` wins; otherwise `api.cors_origins` is reused. Wildcards are never allow-all, and if no allowlist is configured a browser request fails closed. A client that sends no `Origin` (non-browser) is allowed — the IDENTIFY ticket remains the authentication gate.
*   **Well-formed ticket.** A `token` on the handshake URL must pass `validate_ticket()`; authoritative verification still happens at `IDENTIFY`.
*   **Per-IP flood limit.** `websocket.handshake_rate_limit_per_minute`, falling back to `websocket.rate_limit_per_minute` (default `120`), bounds upgrades per minute per canonicalized client IP.

A rejection closes with `1008` (policy violation) or `1013` (throttled) and no socket is accepted. Add the real origin to `websocket.allowed_origins` / `api.cors_origins`, or wait before reconnecting.

### Connection, authentication, and heartbeat

1.  After `accept()`, the server sends `HELLO` (`op: 10`) carrying `heartbeat_interval_ms` (config default `45000`) ([`src/api/websocket/gateway.py`](../../src/api/websocket/gateway.py)).
2.  The client sends `IDENTIFY` (`op: 2`) with a token ticket and an `intents` integer. `validate_intents()` accepts only a non-negative integer within the union of defined bits (bits 0–21, i.e. `0`–`4194303`); anything else closes with `4013`. The privileged bits `GUILD_MEMBERS` (`1 << 1`), `GUILD_PRESENCES` (`1 << 8`), and `MESSAGE_CONTENT` (`1 << 15`) are rejected with `4014` ([`src/api/websocket/intents.py`](../../src/api/websocket/intents.py), [`src/core/events/types.py`](../../src/core/events/types.py), [Intents](../websocket/intents.md)). A user at `max_connections_per_user` (default `5`) is closed with `4008` ([`src/api/websocket/handlers/connection.py`](../../src/api/websocket/handlers/connection.py)).
3.  Success returns `DISPATCH` (`op: 0`) with `t: "READY"`, a `session_id`, and a sequence number `s`. Save both.
4.  The client sends `HEARTBEAT` (`op: 1`) and the server answers `HEARTBEAT_ACK` (`op: 11`). The monitor closes a connection that misses two consecutive heartbeat intervals with `4009` ([`src/api/websocket/gateway.py`](../../src/api/websocket/gateway.py)).
5.  To resume after a drop, send `RESUME` (`op: 6`) with `token`, `session_id`, and the last `seq`. Success returns `DISPATCH` with `t: "RESUMED"` and replays buffered events; failure returns `INVALID_SESSION` (`op: 9`, `d: false`), after which a fresh `IDENTIFY` is required. Sessions use an inactivity timeout (`websocket.session_timeout_ms`, default `60000`) and a hard lifetime cap of 7 days ([`src/api/websocket/session.py`](../../src/api/websocket/session.py)). See [Resume a session](../websocket/connection.md#resume-a-session).

### Gateway close codes

Codes are defined by `GatewayCloseCode` in [`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py); resumability comes from `RESUMABLE_CLOSE_CODES` / `is_resumable()` in the same file. This is the complete defined set:

| Code | Name | Resumable | Meaning / fix |
|---|---|---|---|
| `1000` | `NORMAL_CLOSURE` | No | Clean disconnect. No action. |
| `1001` | `GOING_AWAY` | No | Endpoint going away. Reconnect with a new session. |
| `4000` | `UNKNOWN_ERROR` | Yes | Generic internal error. Resume; re-identify if resume fails. |
| `4001` | `UNKNOWN_OPCODE` | Yes | Unrecognized or echoed opcode. Send only [client opcodes](../websocket/opcodes.md), then resume. |
| `4002` | `DECODE_ERROR` | Yes | Malformed JSON or invalid frame shape. Fix the payload, then resume. |
| `4003` | `NOT_AUTHENTICATED` | Yes | State-mutating opcode before `IDENTIFY`. Authenticate, then resume. |
| `4004` | `AUTHENTICATION_FAILED` | No | Token rejected. Get a fresh token and re-identify; do **not** resume. |
| `4005` | `ALREADY_AUTHENTICATED` | Yes | `IDENTIFY` sent again while `READY`. Resume instead. |
| `4007` | `INVALID_SEQ` | Yes | Reserved. An invalid resume `seq` currently returns `INVALID_SESSION` (`d: false`) instead. |
| `4008` | `RATE_LIMITED` | Yes | Per-user connection cap or worker connection capacity. Close another session or back off before reconnecting. |
| `4009` | `SESSION_TIMED_OUT` | Yes | Missed heartbeats or expired session. Resume while the window is open; otherwise re-identify. |
| `4010` | `INVALID_SHARD` | No | Reserved sharding error. |
| `4011` | `SHARDING_REQUIRED` | No | Reserved sharding error. |
| `4012` | `INVALID_API_VERSION` | No | Reserved version error. |
| `4013` | `INVALID_INTENTS` | No | `intents` is not a valid mask. Fix the integer. |
| `4014` | `DISALLOWED_INTENTS` | No | Privileged intents without approval. Remove those bits. |
| `4015` | `VERSION_OUTDATED` | No | Reserved version error. |
| `4016` | `SERVER_MAINTENANCE` | No | Reserved maintenance error. |
| `4017` | `SERVER_SHUTDOWN` | No | The worker is draining or shutting down. Reconnect to a healthy node. |
| `4019` | `MESSAGE_TOO_BIG` | Yes | Frame exceeded the byte ceiling before parsing. Shrink it, then resume. |

`4006` and `4018` are not defined. Codes marked *reserved* exist in the enum but are not emitted by current handlers; `4017` is the exception, closed on gateway drain and server shutdown. Handshake rejections use the WebSocket standard codes `1008` / `1013`, defined in [`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py) rather than in `GatewayCloseCode`. See [Gateway close codes](../websocket/close-codes.md) for the companion reference.

Handle any close as follows:

1.  Record the code, reason, last opcode, and sequence (`s`).
2.  If resumable, reconnect, wait for `HELLO`, and send `RESUME` with `token`, `session_id`, `seq`.
3.  If not resumable, obtain a fresh token if needed and send `IDENTIFY`.
4.  If the server replies `INVALID_SESSION` (`op: 9`, `d: false`), start a new session.
5.  Always back off on `4008`, `1013`, and HTTP `429`.

## CORS and CSRF

**CORS** is built in [`src/api/config.py`](../../src/api/config.py) from `api.*` settings:

*   `api.cors_origins` is the explicit browser-origin allowlist. The shipped defaults in [`src/config_defaults.py`](../../src/config_defaults.py) contain local dev origins such as `http://localhost:5000`, `http://127.0.0.1:5000`, `http://localhost:8000`, `http://127.0.0.1:8000`, `http://localhost:8443`, and the literal `https://plexichat.com`, `https://app.plexichat.com`, `https://api.plexichat.com`. If the setting is absent entirely, the code-level fallback is `https://plexichat.com`, `https://app.plexichat.com`, `https://api.plexichat.com`, and `https://www.plexichat.com` — these are literal hosts, not `*.plexichat.com` wildcards.
*   Allowed methods default to `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`. The code-level fallback for allowed headers is `Authorization`, `Content-Type`, `X-Requested-With`, `Accept`, `Origin`, `Range`, `X-API-Access-Token`; the shipped config also allows `X-Plexichat-Request` and `X-RateLimit-Bypass` (and does not list `Range`). A `*` in either list is replaced by the defaults.
*   A literal `*` origin is rejected unless `api.allow_wildcard_cors: true`, and is rejected again when `api.cors_allow_credentials: true` (the default) because that combination would let any site make credentialed cross-origin calls. The config fails closed.
*   In the default deployment the client is served by the same backend, so requests are same-origin. CORS failures usually appear with a separate dev server or CDN: add that exact origin (scheme + host + port) to `api.cors_origins` and reload.

**CSRF** applies only to the cookie-authentication fallback, where the browser automatically attaches the session cookie (`__Host-plexichat_token`, or the legacy `plexichat_token` when `Secure` is disabled). A mutating request is any method outside the safe set `GET`, `HEAD`, `OPTIONS`, plus any request carrying a method-override header ([`src/api/middleware/authentication.py`](../../src/api/middleware/authentication.py)). The gate works as follows:

*   `Sec-Fetch-Site: cross-site` is always denied. Fetch metadata may only *deny* — it is never treated as proof of trust.
*   For every other value (`same-origin`, `same-site`, `none`, or missing), the request must still carry `X-Plexichat-Request: 1` **and** pass an `Origin`/`Referer` allowlist check against `api.cors_origins`. `same-origin` is not accepted on its own, and `same-site` is not a security boundary.
*   The `Origin`/`Referer` check succeeds when neither header is present (a non-browser client), or when either header's scheme+host matches a configured CORS origin.
*   A failed gate sets the auth error `CSRF validation failed`; the auth dependency answers `401` with `{"error":{"code":401,"message":"CSRF validation failed"}}` (the `/auth/refresh` route checks CSRF itself and answers `403`). Requests authenticated with `Authorization: Bearer ...` bypass this gate.

Fix a browser-only `401`/`403` by sending `X-Plexichat-Request: 1` on mutating requests and keeping the page origin in `api.cors_origins`. Do not try to set `Sec-Fetch-Site` yourself — the browser controls it. See [API authentication](../api/authentication.md).

## Authentication and session errors

**HTTP APIs.** A missing or invalid credential produces `401` with a typed body such as `{"error":{"code":401,"message":"Invalid token"}}`. If authentication failed because of a backend/system error rather than a bad credential, the server deliberately returns `500` with `"Internal server error during authentication"` so a database outage is not misreported as a bad token ([`src/api/middleware/authentication.py`](../../src/api/middleware/authentication.py)). For the `500` variant, check [backend health](#check-the-backend-first) and logs instead of re-authenticating. Locked accounts, frozen accounts, and forced username changes are enforced after authentication and yield `403` ([`src/api/middleware/authentication.py`](../../src/api/middleware/authentication.py)); two-factor challenges gate login.

**Gateway.** The ticket is checked at `IDENTIFY` and `RESUME`:

*   A malformed ticket or failed verification closes `IDENTIFY` with `4004` — do not retry with the same token.
*   A failed `RESUME` returns `INVALID_SESSION` (`op: 9`, `d: false`); start a new session with `IDENTIFY`.
*   Re-authenticating while already `READY` closes with `4005`; missing heartbeats close with `4009`.
*   Revoking one auth session closes only the sockets bound to that session, not every socket of the user ([`src/api/websocket/connection.py`](../../src/api/websocket/connection.py)).

## HTTP error quick reference

These mappings come from [`src/api/routes/exception_mapping.py`](../../src/api/routes/exception_mapping.py) and the authentication middleware:

| Code | Meaning | What to do |
|---|---|---|
| `400` | Invalid request or validation failure | Check the body and fields. |
| `401` | Missing/invalid token | Re-authenticate; see [Authentication and session errors](#authentication-and-session-errors). |
| `403` | Denied permission, ban, lock, or CSRF failure | Check roles/channel access or the CSRF marker header. |
| `404` | Resource missing or URL wrong | Check the path; unusable invites intentionally collapse to `404` to avoid an existence oracle. |
| `409` | Conflict, e.g. already a member | No retry needed. |
| `410` | Gone, e.g. an exhausted invite | Request a new invite. |
| `429` | Rate limited | Read `Retry-After`, then back off; see [Rate limits](#rate-limits). |
| `500` | Internal error, including auth-system errors | Check logs / health, then contact an administrator. |
| `502` / `503` | Usually a reverse proxy or the client placeholder | Check the proxy target and static-client install. |

## Rate limits

*   **HTTP:** throttled routes return `429` with `Retry-After`; the general limiter also emits `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `X-RateLimit-Reset-After`, `X-RateLimit-Bucket`, `X-RateLimit-Scope`, and sometimes `X-RateLimit-Global` ([`src/core/ratelimit/models.py`](../../src/core/ratelimit/models.py)). Use the header and exponential backoff with jitter rather than immediate retries. See [Rate limits](../rate-limits.md).
*   **Static client:** HTML 300 / 60 s (burst 60, fail-closed); assets 1200 / 60 s (burst 120, fail-open). A `429` here is emitted by the static-client middleware itself.
*   **Gateway:** inbound frames are bounded per connection. Examples: `IDENTIFY` and `RESUME` at 5 per 10 s, `HEARTBEAT` at 10 per 10 s, `PRESENCE_UPDATE` at 5 per 10 s, `REQUEST_GUILD_MEMBERS` at 2 per 10 s. Over-budget frames are **silently dropped, not closed**, so a misbehaving client can appear to lose messages without a close code. Excess simultaneous logins are instead closed with `4008` ([`src/api/websocket/handlers/__init__.py`](../../src/api/websocket/handlers/__init__.py)).

## Common environmental failures

**Database.** The default is SQLite at `$XDG_DATA_HOME/plexichat/plexichat.db` (legacy `~/.plexichat/data/plexichat.db`); PostgreSQL is configured under `database.postgres` (host, port, user, password, dbname, sslmode) and pending migrations are applied automatically at startup (`database.migrations.auto_migrate` defaults to `true` but is not consulted) ([`src/config_defaults.py`](../../src/config_defaults.py)). If logins fail with database errors, read the backend log, confirm the configured database is reachable, and verify migrations. For PostgreSQL (the probe is read-only and needs the `psql` client):

```bash
psql -h "$POSTGRES_HOST" -p "${POSTGRES_PORT:-5432}" -U "$POSTGRES_USER" -d "$POSTGRES_DBNAME" -c 'SELECT 1;'
```

**Valkey.** Valkey is **disabled by default** (`valkey.enabled: false`); when enabled it uses `valkey.host` / `valkey.port` (default `localhost:6379`) and speaks the Redis wire protocol ([`src/config_defaults.py`](../../src/config_defaults.py)):

```bash
redis-cli -h "${VALKEY_HOST:-localhost}" -p "${VALKEY_PORT:-6379}" ping    # expect PONG (read-only)
```

Check `valkey.enabled` before blaming Valkey for a slow or session-related symptom.

**Network, proxy, and TLS.** `Failed to fetch` is usually environmental: confirm the port is reachable (`curl -i "$BASE/api/v1/ready"`), that any proxy permits the WebSocket `Upgrade` and long-lived connections, and that the certificate matches the hostname and is not expired. Trusting a self-signed certificate locally is a workaround; installing a valid certificate is the durable fix.

**Corrupt or stale client state.** Clear site data for the client origin, then reload and re-authenticate. Because HTML is `no-store` and hashed assets are immutable, this is the right remedy for a bundle that no longer matches the server ([Static client problems](#static-client-problems)).

## Related documentation

*   [API reference](../api/index.md) and [system endpoints](../api/system.md)
*   [WebSocket gateway](../websocket/README.md), [connection](../websocket/connection.md), [close codes](../websocket/close-codes.md), [opcodes](../websocket/opcodes.md), and [intents](../websocket/intents.md)
*   [Deployment guide](../deployment/index.md) and [Docker troubleshooting](../deployment/docker/troubleshooting.md)
*   [Building a client](../client-development/building-a-client.md) and [client WebSocket guide](../client-development/websocket.md)

When asking for help, include: browser and version, OS, the full console error, the Network tab entry (URL, status, headers), the gateway close code and last sequence number, the output of `curl -i "$BASE/api/v1/health"`, and steps to reproduce.
