# Plexichat REST API

The Plexichat backend exposes an HTTP REST API under a configurable prefix and
a separate WebSocket gateway. This directory holds narrative guides for each
route family; use the generated OpenAPI document for exact request and response
schemas (see [Generated reference](#generated-reference)).

Everything here is verified against committed source (`src/api/`, `src/core/`)
and the defaults in `src/config_defaults.py`. Operators can change those
settings, so the values below are defaults, not guarantees. For a compact
route-by-route index, see the [REST API reference](index.md).

## Contents

- [Base URL and prefixes](#base-url-and-prefixes)
- [Authentication](#authentication)
- [Errors](#errors)
- [Pagination](#pagination)
- [Rate limits](#rate-limits)
- [Endpoint families](#endpoint-families)
- [WebSocket gateway](#websocket-gateway)
- [Generated reference](#generated-reference)

## Base URL and prefixes

| Environment | Base URL |
|---|---|
| Production | `https://api.plexichat.com/api/v1` |
| Local development | `http://localhost:8000/api/v1` |

The API prefix is `api.api_prefix`, default `/api/v1` (`src/api/config.py`,
`src/config_defaults.py`). `src/api/app.py` mounts the whole API router under
that prefix, so every product path in the guides below is relative to it.

The HTTP server binds to `server.host` and `server.port` (defaults `127.0.0.1`
and `8000`). Those keys live under `server`, not `api`: there is no `api.host`
or `api.port`.

Routes mounted **outside** the API prefix (`src/api/app.py`,
`src/api/websocket/gateway.py`):

| Path | Purpose |
|---|---|
| `GET /` | API metadata: `name`, `version`, `docs`, `api`, and `api_docs` when narrative docs are enabled. |
| `GET /health` | Deep health check; same payload as `GET /api/v1/health`. |
| `GET /docs`, `GET /redoc`, `GET /openapi.json` | Generated reference (configurable; see below). |
| `GET /admin` | Redirect to `<admin-base>/ui` when `admin_ui.enabled` is true. |
| `wss://<host>/gateway` | WebSocket gateway. |

`GET /robots.txt` is served by the API router at `/api/v1/robots.txt`
(`src/api/routes/help.py`), not at the application root.

The admin surface is mounted inside the API router at
`<admin-base> = <api_prefix><admin_ui.path>`, default `/api/v1/admin`
(`src/api/routes/__init__.py`, `src/config_defaults.py`). See [Admin](admin.md).

### Probe endpoints

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/api/v1/ready` | `200 {"status":"ready"}` as soon as the HTTP server is bound. No database, Valkey, or filesystem checks (`src/api/routes/health.py`). Never cached. |
| `GET` | `/api/v1/health` | `200` with `status` (`healthy`), `version`, and advisory `events_metrics`, `is_queue_recreate_pending`, and `cross_worker_listener`. A failure of the check itself returns `500`. `GET /health` serves the same payload at the app root. |

Use `/ready` for routing decisions and `/health` for diagnostics.

## Authentication

Most product endpoints require a credential in the `Authorization` header
(enforced in `src/api/middleware/authentication.py`):

```
Authorization: Bearer <session-token>   # user session
Authorization: Bot <bot-token>          # bot credential
```

Obtain a session token through the [Authentication](authentication.md) flows
(`POST /api/v1/auth/login`, `/auth/register`, 2FA, OAuth, passkeys). Browsers
normally receive an HttpOnly `__Host-plexichat_token` cookie (legacy
`plexichat_token` when `Secure` is disabled) instead of a body token;
non-browser clients opt in with `X-Plexichat-Token-Mode: bearer` so the auth
response includes `token`. Cookie-authenticated state changes additionally
require `X-Plexichat-Request: 1` and an allowed `Origin`/`Referer`; bearer and
bot requests are unaffected.

**Optional API access-token gate.** When `api.access_token_required` is true,
protected product endpoints require a second, administrator-issued credential
in a separate header:

```
Authorization: Bearer <session-token>
X-API-Access-Token: <api-access-token>
```

This token identifies the deployment, not the caller, and is checked before
the bearer token. A missing header returns
`401 {"error":{"code":401,"message":"API access token required"}}`; an invalid
one returns `401 {"error":{"code":401,"message":"Invalid API access token"}}`.
Admin routes (they manage their own sessions), public endpoints, the docs
routes, and `/avatars/*` are exempt. Tokens are created and scoped by
administrators via `<admin-base>/security/access-tokens` (see [Admin](admin.md)).
Supplying this header does not replace `Authorization`.

**Public endpoints** need no bearer token
(`src/api/middleware/policy_cache.py`): `/health`, `/status`, `/version`,
`/capabilities`, `/auth/login`, `/auth/register`, `/auth/verify-email`,
`/auth/resend-verification`, `/auth/password-requirements`,
`/telemetry/csp-report`, `/public/license/info`,
`/public/license/challenge`, `/public/license/export`, plus `/`, `/docs`,
`/redoc`, and `/openapi.json` at the app root. `/ready` carries no auth
dependency in `health.py`. `/capabilities/artifacts` is **not** public: it
requires a bearer token (see [System](system.md)).

## Errors

Errors use the `ErrorResponse` model (`src/api/schemas/common.py`) and the
shared formatter (`src/api/middleware/error_handling.py`):

```json
{
  "error": {
    "code": 400,
    "message": "Request validation failed"
  }
}
```

- `error.code` equals the HTTP status code.
- Request-validation failures are normalized to **400**, not 422.
- Mapped domain exceptions return stable generic messages; 5xx messages are
  `Internal server error`. Some errors add fields such as `reason`, `field`,
  or `max_bytes` (for example, an oversized body returns `413` with
  `max_bytes`).
- A rate-limit `429` is the exception to this envelope: the limiter emits
  `{"message":"You are being rate limited.","retry_after":<number>,"global":<bool>,"scope":<string>}`
  together with `X-RateLimit-*` and `Retry-After` headers
  (`src/core/ratelimit/models.py`).

See [Error handling](../errors.md) for the full status-code table.

## Pagination

The shared models (`src/api/schemas/common.py`) define:

- `PaginationParams`: `limit` (integer 1–100, default 50) plus `before` and
  `after` snowflake cursors, encoded as decimal strings.
- `PaginatedResponse`: `items`, `has_more`, and optional `total`.

Individual list routes document their own parameters and response shapes; the
common convention is cursor pagination with `before`/`after` rather than page
numbers. For example, `GET /api/v1/channels/{channel_id}/messages`
(`src/api/routes/messages/messages_list.py`) accepts `limit` (default 50,
maximum 100), `before`, and `after`, and returns a JSON array of message
objects. See [Messages](messages.md) and [Data types](../data-types.md) for ID
and timestamp conventions.

```bash
curl -s "http://localhost:8000/api/v1/channels/123456789/messages?limit=25" \
  -H "Authorization: Bearer $TOKEN"
```

## Rate limits

Rate limiting is enabled by default (`rate_limiting.enabled` in
`src/config_defaults.py`) and enforced in `src/core/ratelimit/`. Defaults:

| Scope | Requests | Window | Burst | Additional caps |
|---|---|---|---|---|
| Global | 25000 | 60 s | 5000 | Backstop for all traffic |
| Per user | 10000 | 60 s | 2500 | `hourly_limit` 300000, `daily_limit` 5000000 |
| Per IP | 5000 | 60 s | 1500 | `hourly_limit` 150000, `daily_limit` 1000000 |
| Static-client HTML (route) | 300 | 60 s | 100 | `rate_limiting.routes.static_client_html` |
| Static-client assets (route) | 5000 | 60 s | 1000 | `rate_limiting.routes.static_client_assets` |

Also configurable: `bot_multiplier` (1.5), `webhook_multiplier` (1.0),
`admin_bypass` (true), and `internal_bypass` (true), so admin and internal
requests may skip limits. Responses carry `X-RateLimit-Limit`,
`X-RateLimit-Remaining`, `X-RateLimit-Reset`, `X-RateLimit-Reset-After`,
`X-RateLimit-Bucket`, and `X-RateLimit-Scope`; `429` adds `Retry-After` and may
add `X-RateLimit-Global` (`src/core/ratelimit/models.py`). See
[Rate limits](../rate-limits.md).

## Endpoint families

Each row maps route modules registered by `src/api/routes/__init__.py` to its
guide. Every path is relative to the API prefix unless noted.

| Family | Route module(s) | Path | Guide |
|---|---|---|---|
| Auth | `src/api/routes/auth/` | `/auth/*` | [Authentication](authentication.md) |
| Users | `src/api/routes/users/` | `/users/*` | [Users](users.md) |
| Settings | `src/api/routes/settings.py` | `/users/@me/settings/*` | [Settings](settings.md) |
| Servers | `src/api/routes/servers/` | `/servers/*` | [Servers](servers.md) |
| Channels | `src/api/routes/channels/` | `/channels/*` | [Channels](channels.md) |
| Messages | `src/api/routes/messages/` | `/channels/{id}/messages`, `/messages/*` | [Messages](messages.md) |
| Reactions | `src/api/routes/reactions.py` | `/channels/{id}/messages/{id}/reactions*` | [Reactions](reactions.md) |
| Relationships | `src/api/routes/relationships/` | `/relationships/*` | [Relationships](relationships.md) |
| Presence | `src/api/routes/presence.py` | `/users/@me/presence`, `/users/{id}/presence` | [Presence](presence.md) |
| Webhooks | `src/api/routes/webhooks.py` | `/webhooks/*` | [Webhooks](webhooks.md) |
| Avatars | `src/api/routes/avatars/` | `/avatars/*` | [Avatars](avatars.md) |
| Emojis | `src/api/routes/emojis.py` | `/servers/{id}/emojis*` | [Emojis](emojis.md) |
| Soundboard | `src/api/routes/soundboard.py` | `/servers/{id}/soundboard*` | [Soundboard](soundboard.md) |
| Features | `src/api/routes/features/` | `/users/@me/features`, `/admin/tiers`, `/admin/badges`, `/features/*` | [Features](features.md) |
| Search | `src/api/routes/search.py` | `/search/*` | [Search](search.md) |
| Notifications | `src/api/routes/notifications.py` | `/users/@me/notifications*` | [Notifications](notifications.md) |
| Polls | `src/api/routes/polls.py` | `/polls/*` | [Polls](polls.md) |
| Voice | `src/api/routes/voice.py` | `/voice/*` | [Voice](voice.md) |
| Media | `src/api/routes/media.py`, `src/api/media_serving.py` | `/media/*`, `/media/attachments/{filename}` | [Media](media.md) |
| Reports | `src/api/routes/reports.py` | `/reports/*` | [Reports](reports.md) |
| Feedback | `src/api/routes/feedback.py` | `/feedback/*` | [Feedback](feedback.md) |
| Telemetry | `src/api/routes/telemetry.py` | `/telemetry/*` | [Telemetry](telemetry.md) |
| System / utilities | `health.py`, `version.py`, `config.py`, `help.py`, `qr.py`, `capabilities.py` | `/health`, `/ready`, `/version`, `/status`, `/capabilities`, `/capabilities/artifacts`, `/help/*`, `/qr` | [System](system.md) |
| Admin | `src/api/routes/admin/` | `<admin-base>/*` (default `/api/v1/admin`) | [Admin](admin.md) |

Additional route families are mounted but have no dedicated guide in this
directory; use the OpenAPI document for their schemas: threads
(`src/api/routes/threads.py`), bots (`/bots`), applications (`/applications`),
stickers (`/stickers`), storage (`/storage`), artifacts (`/artifacts`),
PlexiSuite (`/suite`, `/suite/stash`, `/suite/sum`), federation (`/federation`),
PlexiJoin (`/Join`), and public license (`/public/license`).

## WebSocket gateway

- Endpoint: `wss://api.plexichat.com/gateway` (development:
  `ws://localhost:8000/gateway`).
- `@router.websocket("/gateway")` in `src/api/websocket/gateway.py`; the router
  is mounted without the API prefix in `src/api/app.py`.
- Lifecycle: accept, send `HELLO` with the heartbeat interval, then wait for
  `IDENTIFY` or `RESUME` before dispatching events.
- Opcodes include `50 RATCHET_UPDATE`, `60–67` artifact and SUM
  subscribe/unsubscribe/op/sync, and `68 ARTIFACT_OP_REJECTED`
  (`src/api/websocket/opcodes.py`).

See the [Gateway and WebSocket](../websocket/index.md),
[Connection](../websocket/connection.md), [Opcodes](../websocket/opcodes.md),
and [Events](../websocket/events.md) guides.

## Generated reference

| Resource | Default path | Config key |
|---|---|---|
| Swagger UI | `/docs` | `api.docs_url` |
| ReDoc | `/redoc` | `api.redoc_url` |
| OpenAPI JSON | `/openapi.json` | `api.openapi_url` |

The defaults come from `src/api/config.py` and `src/config_defaults.py`.
`src/api/app.py` uses `config.openapi_url` for the FastAPI app and registers
the Swagger UI and ReDoc routes only when their URLs are configured; setting a
value to `null` disables that surface. The narrative documentation in this
repository is served by a separate docs router at `docs.path`, default
`/docs/api` (`src/api/app.py`, `src/api/routes/docs/`) — do not confuse
`/docs/api` with Swagger UI at `/docs`. `GET /` reports the effective `docs`,
`api`, and `api_docs` paths.

## Runnable example

```bash
API=http://localhost:8000/api/v1

# Public endpoints
curl -s "$API/version"
curl -s "$API/ready"

# Non-browser login: returns "token" in the JSON body
TOKEN=$(curl -s -X POST "$API/auth/login" \
  -H 'Content-Type: application/json' \
  -H 'X-Plexichat-Token-Mode: bearer' \
  -d '{"username":"alice","password":"example-password"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin).get("token") or "")')

# Authenticated call and a cursor-paginated list
curl -s "$API/users/@me" -H "Authorization: Bearer $TOKEN"
curl -s "$API/channels/123456789/messages?limit=25" \
  -H "Authorization: Bearer $TOKEN"
```
