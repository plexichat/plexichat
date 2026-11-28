# Troubleshoot client issues

This guide covers the Plexichat **web client** and the WebSocket **gateway** it connects to. In a default deployment the client is not a separate server: the backend serves the built Vite bundle through `StaticClientMiddleware` when `static_client.enabled: true` (see [Static client configuration](../deployment/configuration/config-static-client.md) and [Static client feature](../features/static-client.md)).

Every behavior described here is taken from the committed backend source; the owning file is named inline so you can verify a claim against your own build.

## Quick triage

| Symptom | First check | Go to |
|---|---|---|
| Page shows "The web client is not installed yet" | `GET /` returns `503` | [Client not installed or stale](#client-not-installed-or-serving-a-stale-bundle) |
| "Failed to fetch" in the console | CORS allowlist and request headers | [CORS and CSRF](#cors-and-csrf) |
| WebSocket closes with a `4xxx` code | Close code and resumability | [Gateway close codes](#gateway-close-codes) |
| Every API call returns `401` | Token / session validity | [Token and session errors](#token-and-session-errors) |
| `403` on a write made from the browser | CSRF marker header | [CORS and CSRF](#cors-and-csrf) |
| `429` responses | `Retry-After` header | [Rate limits](#rate-limits) |
| `/health` fails or is slow | Database / Valkey / workers | [Check server health first](#check-server-health-first) |

## Check server health first

Rule out the backend before debugging the browser. With the default bind address and port (`server.host: 127.0.0.1`, `server.port: 8000`, overridable with `--host` / `--port` or the `PORT` environment variable):

```bash
BASE=http://127.0.0.1:8000   # change to your backend origin

curl -i "$BASE/health"           # root-level probe (src/api/app.py)
curl -i "$BASE/api/v1/ready"     # liveness only
curl -i "$BASE/api/v1/health"    # status/version + advisory metrics
curl -i "$BASE/api/v1/status"    # state, uptime, maintenance message
```

What each endpoint actually returns:

*   `/api/v1/ready` — a minimal orchestrator probe: `{"status":"ready"}` with HTTP `200` and `Cache-Control: no-store`. It performs **no** database, Valkey, or filesystem checks ([`src/api/routes/health.py`](../../src/api/routes/health.py)).
*   `/api/v1/health` (and the root `/health` alias) — `status` and `version` are the contract. It also returns `events_metrics` (dropped-event count, subscribers, queue size/max), `is_queue_recreate_pending`, and `cross_worker_listener` when available. Those extra fields are **advisory**: a failure to collect them leaves `status: "healthy"` intact and logs at DEBUG, so they are normal during cold boot. A genuine failure of the endpoint itself is `500` ([`src/api/routes/health.py`](../../src/api/routes/health.py)).
*   `/api/v1/status` — `state`, `version`, `uptime_seconds`, `maintenance_message`, and related shutdown fields. Clients are expected to poll it (60s normally, 5s when state is not `running`) to learn about maintenance and restarts ([`src/api/routes/version.py`](../../src/api/routes/version.py)).

If `/api/v1/ready` responds but the client still fails, the problem is in the client bundle, CORS/CSRF, or the gateway — continue below. If `/api/v1/health` returns `500`, read the backend logs and fix the server before touching client code. See also [Docker troubleshooting](../deployment/docker/troubleshooting.md) and [Admin troubleshooting](../admin/troubleshooting.md).

## Client not installed or serving a stale bundle

The static client is **off by default** (`static_client.enabled: false`). When enabled it downloads `dist.zip` from the GitLab Releases API, verifies its SHA-256 (`git_lab.require_sha256: true`), extracts it to `install_dir` (default `~/.plexichat/client/<version>`) and tracks the active version in a `current_version` pointer. The serving middleware is installed outermost and handles ETag / `304` / `Range`, SPA fallback, security headers, and per-request `/config.js` generation ([`src/static_client/README.md`](../../src/static_client/README.md)).

Diagnostic steps:

```bash
curl -i "$BASE/"           # 200 index.html, 503 placeholder, or 429
curl -i "$BASE/config.js"  # window.PLEXICHAT_CONFIG = { serverUrl: "...", ... }
```

*   **`503` with an HTML page that says the web client is not installed yet.** The middleware found no valid install directory or no `current_version`. Enable `static_client.enabled: true` / `serve: true` in config, or install a release under `~/.plexichat/client/<version>` and create the `current_version` pointer. The placeholder includes `Retry-After: 30`.
*   **`429` on HTML.** The HTML tier is limited to 300 requests / 60s (burst 60) and **fails closed**: if the rate limiter is unavailable the request is denied. The asset tier (1200 / 60s, burst 120) fails open. Back off and check the rate-limiter configuration ([`src/static_client/router.py`](../../src/static_client/router.py)).
*   **Wrong API/gateway host.** `/config.js` is generated per request. Its `serverUrl` comes from `static_client.config_injection.public_server_url`, then `PLEXICHAT_PUBLIC_SERVER_URL`, then the request's `Origin`/`Host`. If the client talks to the wrong host, fix that setting rather than editing a bundled file.
*   **Stale UI after an upgrade.** Hashed assets are served with `Cache-Control: public, max-age=31536000, immutable`, while HTML is `no-store, max-age=0`. A hard reload or clearing site data for the origin is the correct fix; do not delete individual hashed files by hand.
*   **A deep link such as `/app/...` returns the SPA shell**, while `/api/...`, `/admin`, `/docs`, `/gateway`, `/health`, and `/status` are explicitly excluded from SPA fallback. An unexpected `404`/HTML shell on an API path means a reverse proxy is rewriting paths before they reach the backend.
*   **`/invite/CODE`** is redirected (`302`) to `/app.html?invite=CODE`.

## Debug in the browser

**Open Developer Tools:**

*   Chrome / Edge: `F12` or `Ctrl+Shift+I` (Windows) / `Cmd+Option+I` (macOS); or right-click → **Inspect**.
*   Firefox: `F12` or `Ctrl+Shift+I` (Windows) / `Cmd+Option+I` (macOS); or right-click → **Inspect Element**.
*   Safari: enable the Develop menu in **Safari → Preferences → Advanced**, then press `Cmd+Option+I`.

**Console:** red entries are errors that stop execution, yellow are warnings, blue are informational. The messages that matter most here are CORS failures, `401`/`403`/`429` fetch responses, and gateway close codes.

**Network tab:** filter by failed requests and inspect URL, method, request/response headers, status, and body. Filter by `WS` to inspect the gateway connection; a successful upgrade shows status `101` and the frames can be read in the **Messages** sub-tab.

**Performance / Memory tabs:** record a timeline while reproducing a slow action and look for long tasks and repeated script execution; take two heap snapshots around the action and compare them to find retained objects.

Two small probes you can paste into the console:

```javascript
// 1. See exactly which URL and headers a request uses
const originalFetch = window.fetch;
window.fetch = (...args) => { console.log("fetch:", args[0], args[1]); return originalFetch.apply(this, args); };

// 2. Probe the gateway: a bare socket is accepted, then closed with a policy code
const ws = new WebSocket("ws://127.0.0.1:8000/gateway");
ws.onopen = () => console.log("gateway open");
ws.onclose = (e) => console.log("gateway closed:", e.code, e.reason);
ws.onmessage = (e) => console.log("frame:", e.data);
```

`onclose` with `1008` (policy violation) or `1013` (try again later) means the handshake was rejected before authentication — see [Gateway handshake](#gateway-handshake). A `4xxx` close after `HELLO` is a protocol/auth problem — see [Gateway close codes](#gateway-close-codes).

If the issue disappears in a private window, suspect cached site data; if it disappears in another browser, suspect a browser extension; if it fails everywhere, go back to [health checks](#check-server-health-first).

## Gateway connection and close codes

The gateway endpoint is `/gateway` ([`src/api/websocket/gateway.py`](../../src/api/websocket/gateway.py)). For the full handshake/IDENTIFY/resume walkthrough see [Gateway connection](../websocket/connection.md).

### Gateway handshake

Before the WebSocket upgrade is accepted, `validate_handshake()` ([`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py)) enforces:

*   **Browser `Origin` allowlist.** An explicit `websocket.allowed_origins` wins; otherwise `api.cors_origins` is reused. A wildcard is never an allow-all, and if no allowlist is configured a browser request fails closed. Non-browser clients that send no `Origin` are allowed.
*   **Well-formed ticket.** A `token` supplied on the handshake URL must pass `validate_ticket()`; authoritative verification still happens at `IDENTIFY`.
*   **Per-IP flood limit.** `websocket.handshake_rate_limit_per_minute` (falling back to `websocket.rate_limit_per_minute`, default `120`) bounds upgrade attempts per minute.

A rejected handshake is closed with `1008` (policy violation) or `1013` (flood/throttle), and no socket is accepted. Fix by adding the real client origin to `websocket.allowed_origins` / `api.cors_origins`, or by waiting before reconnecting.

### Connection, auth, and heartbeat

1. After `accept()`, the server sends `HELLO` (`op: 10`) with `heartbeat_interval_ms` (config default `45000`).
2. The client sends `IDENTIFY` (`op: 2`) with a token ticket, an `intents` integer, optional `properties`, and optional `compress: true`. A valid intent mask is `0`–`4194303`; privileged bits (`GUILD_MEMBERS`, `GUILD_PRESENCES`, `MESSAGE_CONTENT`) are rejected with `4014` ([Intents](../websocket/intents.md)). A user already at `max_connections_per_user` (default `5`) is rejected with `4008`.
3. Success returns `DISPATCH` (`op: 0`) with `t: "READY"`, a `session_id`, and a sequence number `s`. Save both.
4. The client sends `HEARTBEAT` (`op: 1`); the server answers `HEARTBEAT_ACK` (`op: 11`). The server's monitor closes a connection that misses two heartbeat intervals with `4009`.
5. To resume after a drop, send `RESUME` (`op: 6`) with `token`, `session_id`, and the last `seq`. Success returns `DISPATCH` with `t: "RESUMED"` and replays missed events; failure returns `INVALID_SESSION` (`op: 9`) with `d: false`, after which you must send a fresh `IDENTIFY`. Sessions have an inactivity timeout (`websocket.session_timeout_ms`, default `60000`) and an absolute lifetime cap of 7 days ([`src/api/websocket/session.py`](../../src/api/websocket/session.py)).

See [Resume a session](../websocket/connection.md#resume-a-session) for the exact frame format.

### Gateway close codes

Close codes are defined in `GatewayCloseCode` in [`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py); resumability is decided by `RESUMABLE_CLOSE_CODES` and `is_resumable()` in the same file. This table is the complete defined set:

| Code | Name | Resumable | Sent by current server | Meaning / fix |
|---|---|---|---|---|
| `1000` | `NORMAL_CLOSURE` | No | Yes (generic clean close) | Clean disconnect. No action. |
| `1001` | `GOING_AWAY` | No | No (defined only) | Endpoint going away. Reconnect with a new session. |
| `4000` | `UNKNOWN_ERROR` | Yes | Yes | Generic internal error. Resume; re-identify if resume fails. |
| `4001` | `UNKNOWN_OPCODE` | Yes | Yes | Unrecognized/echoed opcode. Send only [client opcodes](../websocket/opcodes.md), then resume. |
| `4002` | `DECODE_ERROR` | Yes | Yes | Malformed JSON, invalid shape, or non-object frame. Fix the payload, then resume. |
| `4003` | `NOT_AUTHENTICATED` | Yes | Yes | State-mutating opcode sent before `IDENTIFY`. Authenticate, then resume. |
| `4004` | `AUTHENTICATION_FAILED` | No | Yes | Token rejected. Get a fresh token and send a new `IDENTIFY`; do **not** resume. |
| `4005` | `ALREADY_AUTHENTICATED` | Yes | Yes | `IDENTIFY` sent again while `READY`. Resume instead. |
| `4007` | `INVALID_SEQ` | Yes | No (defined only) | Reserved. Today an invalid resume `seq` returns `INVALID_SESSION` (`d: false`) instead. |
| `4008` | `RATE_LIMITED` | Yes | Yes | Gateway rate limit or per-user connection cap. Back off before resuming; do not tight-loop. |
| `4009` | `SESSION_TIMED_OUT` | Yes | Yes | Heartbeats missed or session expired. Resume while still in the window; otherwise re-identify. |
| `4010` | `INVALID_SHARD` | No | No (defined only) | Reserved sharding error. |
| `4011` | `SHARDING_REQUIRED` | No | No (defined only) | Reserved sharding error. |
| `4012` | `INVALID_API_VERSION` | No | No (defined only) | Reserved version error. |
| `4013` | `INVALID_INTENTS` | No | Yes | `intents` is not an integer `0`–`4194303`. Fix the value. |
| `4014` | `DISALLOWED_INTENTS` | No | Yes | Privileged intents requested without approval. Remove those bits. |
| `4015` | `VERSION_OUTDATED` | No | No (defined only) | Reserved version error. |
| `4016` | `SERVER_MAINTENANCE` | No | No (defined only) | Reserved maintenance error. |
| `4017` | `SERVER_SHUTDOWN` | No | No (defined only) | Reserved shutdown error. |
| `4019` | `MESSAGE_TOO_BIG` | Yes | Yes | Frame exceeded the byte ceiling before parsing. Shrink the payload, then resume. |

`4006` is not defined. Codes marked *defined only* exist in the enum but are not emitted by the current handlers; treat them as protocol compatibility. Handshake rejections use WebSocket standard codes `1008` / `1013`, which are defined in [`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py) rather than `GatewayCloseCode`.

How to handle any close:

1. Record the close code, reason, and the last opcode and sequence (`s`) received.
2. If the code is resumable, reconnect, wait for `HELLO`, and send `RESUME` with `token`, `session_id`, `seq` ([Connection](../websocket/connection.md#resume-a-session)).
3. If not resumable, obtain a fresh token if needed and send `IDENTIFY`.
4. If the server replies `INVALID_SESSION` (`op: 9`, `d: false`), the session cannot be resumed — start a new one.
5. Always back off on `4008`, `1013`, or HTTP `429`.

See [Gateway close codes](../websocket/close-codes.md) for the companion reference.

## CORS and CSRF

**CORS** is configured under `api` ([`src/api/config.py`](../../src/api/config.py)):

*   `api.cors_origins` is an explicit list of allowed browser origins. If omitted, a small built-in list of `https://*.plexichat.com` origins is used; the shipped defaults also include local dev origins such as `http://localhost:5000`, `http://localhost:8000`, and `http://localhost:8443`.
*   A literal `*` is rejected unless `api.allow_wildcard_cors: true`, and is rejected again when `api.cors_allow_credentials: true` (the default) because that combination would allow any site to make credentialed cross-origin calls. The configuration fails closed rather than allowing it.
*   Allowed methods default to `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`; allowed headers include `Authorization`, `Content-Type`, `X-Requested-With`, `Accept`, `Origin`, `Range`, `X-API-Access-Token`.
*   In the default deployment the client is served by the same backend, so requests are same-origin. CORS problems usually appear when you run a separate dev server or CDN: add that exact origin (scheme + host + port) to `api.cors_origins` and reload. Static assets served by the client middleware deliberately emit **no** `Access-Control-Allow-Origin` header.

**CSRF** applies only to the cookie-authentication fallback, where the browser automatically attaches the `plexichat_token` cookie. A state-changing request (any method other than `GET`, `HEAD`, `OPTIONS`, or one using a method-override header) must pass the gate in [`src/api/middleware/authentication.py`](../../src/api/middleware/authentication.py):

*   If the browser sends `Sec-Fetch-Site: cross-site`, the request is rejected.
*   `Sec-Fetch-Site: same-origin` is accepted after an Origin/Referer allowlist check; `same-site`, `none`, and missing values require **both** the `X-Plexichat-Request: 1` marker header and an Origin/Referer matching `api.cors_origins`. `same-site` alone is not a boundary.
*   A failed gate yields `403` with body `{"error":{"code":403,"message":"CSRF validation failed"}}`. Requests authenticated with an `Authorization: Bearer ...` header do not go through this gate.

Fix a browser-only `403` by sending the `X-Plexichat-Request: 1` header on mutating requests and keeping the page origin in `api.cors_origins`. Do not try to set `Sec-Fetch-Site` yourself — the browser controls it. See [API authentication](../api/authentication.md) for the auth flows.

## Token and session errors

**HTTP APIs.** A missing or invalid credential produces `401` with a typed body, for example `{"error":{"code":401,"message":"Invalid token"}}`. If authentication failed because of a backend/system error rather than a bad credential, the server deliberately returns `500` with `"Internal server error during authentication"` so a database outage is not misreported as a bad token ([`src/api/middleware/authentication.py`](../../src/api/middleware/authentication.py)). Fix by re-authenticating to obtain a new token; if you see the `500` variant, check [server health](#check-server-health-first) and logs instead.

**Gateway.** The ticket is validated at `IDENTIFY` and at `RESUME`:

*   A malformed ticket or a failed verification closes IDENTIFY with `4004` — do not retry with the same token.
*   A failed RESUME returns `INVALID_SESSION` (`op: 9`, `d: false`); start a new session with `IDENTIFY`.
*   Re-authenticating while already `READY` closes with `4005`.
*   Missing heartbeats close with `4009`.
*   Revoking one auth session closes only the sockets bound to that session, not every socket of the user ([`src/api/websocket/connection.py`](../../src/api/websocket/connection.py)).

Check the account state too: locked accounts and forced username changes are enforced after authentication, and two-factor challenges gate login.

## HTTP error quick reference

These status codes are produced by the committed route/error mapping ([`src/api/routes/exception_mapping.py`](../../src/api/routes/exception_mapping.py)):

| Code | Meaning | What to do |
|---|---|---|
| `400` | Invalid request / validation failure | Check the request body and fields. |
| `401` | Unauthorized — missing or invalid token | Re-authenticate; see [Token and session errors](#token-and-session-errors). |
| `403` | Forbidden — denied permission, ban, or CSRF failure | Check roles/channel access or the CSRF marker header. |
| `404` | Not found — resource missing or URL wrong | Check the path; unusable invites intentionally collapse to `404`. |
| `409` | Conflict — e.g. already a member | No retry needed. |
| `410` | Gone — invite exhausted | Request a new invite. |
| `429` | Rate limited | Read `Retry-After`, then back off; see [Rate limits](#rate-limits). |
| `500` | Internal server error (including auth-system errors) | Check backend logs / health, then contact an administrator. |
| `502` / `503` | Usually from a reverse proxy, or the client placeholder | Check the proxy target and the static-client install. |

## Rate limits

*   **HTTP:** `429` responses carry a `Retry-After` header. Use it and apply exponential backoff with jitter rather than retrying immediately. See [Rate limits](../rate-limits.md).
*   **Static client:** HTML 300 / 60s (burst 60, fail-closed); assets 1200 / 60s (burst 120, fail-open). A `429` here is emitted by the static-client middleware itself.
*   **Gateway:** inbound frames are bounded per connection, including per-opcode ceilings (for example `IDENTIFY` and `RESUME` at 5 per 10s, `HEARTBEAT` at 10 per 10s). Over-budget frames are **silently dropped, not closed**, so a misbehaving client can appear to "lose" messages without a close code. Excess simultaneous logins are instead closed with `4008` ([`src/api/websocket/handlers/__init__.py`](../../src/api/websocket/handlers/__init__.py)).

## Common failure modes and real fixes

**Database errors.** The default database is **SQLite** at `~/.plexichat/data/plexichat.db`; PostgreSQL is configured under `database.postgres` (host, port, user, password, dbname, sslmode). If logins fail with database errors, check the backend log first, confirm the configured database is reachable, and verify migrations (`database.migrations.auto_migrate`). With PostgreSQL, test connectivity using the configured credentials, for example:

```bash
psql -h "$POSTGRES_HOST" -U "$POSTGRES_USER" -d "$POSTGRES_DBNAME" -c 'SELECT 1;'
```

**Valkey errors.** Valkey is **disabled by default** (`valkey.enabled: false`). When enabled it uses `valkey.host` / `valkey.port` (default `localhost:6379`) and speaks the Redis wire protocol, so a reachability check is:

```bash
redis-cli -h "${VALKEY_HOST:-localhost}" -p 6379 ping    # expect PONG
```

Check `valkey.enabled` in config before assuming Valkey is the cause of a slow or session-related symptom.

**Network, proxy, and TLS.** A `Failed to fetch` error is usually environmental: confirm the backend port is reachable (`curl -i "$BASE/api/v1/ready"`), that any proxy permits the `WebSocket Upgrade` and long-lived connections, and that the certificate matches the hostname and is not expired. For a self-signed certificate, trusting it in the browser/OS is a local workaround; installing a valid certificate is the durable fix.

**Corrupt or stale client state.** Use your browser's site-data controls to clear cached data for the client origin, then reload and re-authenticate. Because HTML is `no-store` and hashed assets are immutable, this is the right remedy for a bundle that no longer matches the server; see [Client not installed or serving a stale bundle](#client-not-installed-or-serving-a-stale-bundle).

## Related documentation

*   [API reference](../api/index.md) and [system endpoints](../api/system.md)
*   [WebSocket gateway](../websocket/README.md), [close codes](../websocket/close-codes.md), [opcodes](../websocket/opcodes.md), and [intents](../websocket/intents.md)
*   [Deployment guide](../deployment/index.md) and [Docker troubleshooting](../deployment/docker/troubleshooting.md)
*   [Building a client](../client-development/building-a-client.md) and [client WebSocket guide](../client-development/websocket.md)

When asking for help, include: browser and version, OS, the full console error, the Network tab entry (URL, status, headers), the gateway close code and last sequence number, the output of `curl -i "$BASE/api/v1/health"`, and the steps to reproduce.
