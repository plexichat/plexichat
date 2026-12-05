# Rate limits

Plexichat applies several layers of request protection to keep the API stable under normal traffic and abuse. This page describes the shipped behavior and the **configurable defaults**. The single source of truth for the documented defaults is `src/config_defaults.py` (`rate_limiting`), merged into runtime config at startup. Enforcement reads runtime config through `utils.config`; the fallbacks in `src/core/ratelimit/config.py` are deliberately kept aligned with `config_defaults.py` so a missing key never enforces stale limits. For the full set of configuration keys, see [Rate limiting configuration](deployment/configuration/config-rate-limiting.md).

## How rate limiting is switched on

At startup, `src/server/initializer.py` reads `rate_limiting.enabled` (default `true`). When it is enabled the server calls `ratelimit.setup(...)`, passing `bot_multiplier` and `webhook_multiplier` from config and enabling the global layer. When it is `false`, `setup()` is not called and the ASGI middleware passes requests through without limiting.

Storage is selected in this order: Valkey when available, otherwise the shared database, otherwise per-process in-memory storage. The server logs a security warning for the in-memory fallback because each Uvicorn worker then keeps independent counters, which allows rate-limit bypass across workers. Use a shared Valkey or database backend in production.

The middleware also short-circuits whenever `ratelimit.is_setup()` is false, before any request is checked.

## Default limits

All values below are overridable under `rate_limiting` in `config.yaml`. If a key is missing, the fallback in `src/core/ratelimit/config.py` applies. `RateLimitConfig.effective_limit` is `requests + burst`, so a configured burst raises the total bucket capacity above the base `requests` figure.

### Global backstop

Applies to every request, keyed by user when authenticated and by IP otherwise. It uses a token bucket and is not itself counted in the global layer.

*   `25000` requests per `60.0` seconds, burst `5000`

```yaml
rate_limiting:
  global:
    requests: 25000
    window_seconds: 60.0
    burst: 5000
```

### Per-user limits

Applies to each authenticated user with a sliding window, plus hourly and daily ceilings.

*   `10000` requests per `60.0` seconds, burst `2500`
*   `300000` per hour, `5000000` per day

```yaml
rate_limiting:
  user:
    requests: 10000
    window_seconds: 60.0
    burst: 2500
    hourly_limit: 300000
    daily_limit: 5000000
```

### Per-IP limits

Applies to each client IP address, including unauthenticated traffic. Also a sliding window with hourly and daily ceilings.

*   `5000` requests per `60.0` seconds, burst `1500`
*   `150000` per hour, `1000000` per day

```yaml
rate_limiting:
  ip:
    requests: 5000
    window_seconds: 60.0
    burst: 1500
    hourly_limit: 150000
    daily_limit: 1000000
```

### Static client limits

The static web client is limited by resource name through `static_client:html` and `static_client:assets`. Both are IP-scoped and wired from config (see `DEFAULT_ROUTE_LIMITS` in `src/core/ratelimit/config.py` and the `rate_limiting.routes` block in `src/config_defaults.py`).

*   `static_client:html` — `300` per `60.0` seconds, burst `100`, `6000` per hour (sliding window)
*   `static_client:assets` — `5000` per `60.0` seconds, burst `1000`, `180000` per hour (token bucket)

```yaml
rate_limiting:
  routes:
    static_client_html:
      requests: 300
      window_seconds: 60.0
      burst: 100
      hourly_limit: 6000
    static_client_assets:
      requests: 5000
      window_seconds: 60.0
      burst: 1000
      hourly_limit: 180000
```

### Multipliers and bypass

```yaml
rate_limiting:
  bot_multiplier: 1.5
  webhook_multiplier: 1.0
  admin_bypass: true
  internal_bypass: true
```

| Field | Default | What it actually does |
|---|---|---|
| `bot_multiplier` | `1.5` | Applied by the manager **only** to routes listed in `BOT_HIGHER_LIMIT_ROUTES` (`POST`/`GET /channels/{id}/messages` and message reaction add/remove). It is not a global bot multiplier. |
| `webhook_multiplier` | `1.0` | Applied to requests identified as webhook traffic. |
| `admin_bypass` | `true` | Administrators bypass rate limiting entirely when the bypass is enabled. |
| `internal_bypass` | `true` | Requests marked internal server-side bypass rate limiting entirely. |

Bypass is decided in `src/core/ratelimit/manager/bypass.py` and checked **before** any bucket is evaluated in `src/core/ratelimit/manager/core.py`. An admin or internal request therefore skips the global, user, IP, and route layers alike — not just the per-user layer. Bypass evaluation fails closed: if the config cannot be read or a custom bypass hook raises, the request is limited rather than allowed through.

There is also a bypass secret. A request carrying `X-RateLimit-Bypass` whose value equals the configured secret is treated as internal. The comparison uses `hmac.compare_digest` on UTF-8 encodings so a malformed header is simply treated as "no bypass" instead of raising a `500`. See `src/api/middleware/rate_limiting.py` and `src/core/ratelimit/middleware.py`.

## Route-level limits

`DEFAULT_ROUTE_LIMITS` in `src/core/ratelimit/config.py` defines stricter caps for sensitive or high-volume routes. These are checked in addition to the global and user/IP layers. Representative entries (all literal values from that table):

| Route | Limit | Algorithm / scope |
|---|---|---|
| `POST /auth/login` | 5 per 60s, hourly 20 | fixed window / route |
| `POST /auth/register` | 3 per 60s, hourly 10, daily 20 | fixed window / route |
| `POST /auth/2fa` | 5 per 60s, burst 2 | sliding window / route |
| `POST /auth/2fa/confirm`, `POST /auth/2fa/disable`, `POST /auth/2fa/enable` | 5 per 60s each | fixed window / route |
| `POST /auth/password-reset/request` | 3 per 3600s | fixed window / route |
| `POST /auth/refresh` | 30 per 60s | fixed window / route |
| `POST /channels/{id}/messages` | 10 per 5s, burst 5 | token bucket / resource |
| `PUT`/`DELETE /channels/{id}/messages/{msg_id}/reactions/{emoji}` | 1 per 0.25s, burst 1 | token bucket / resource |
| `GET /channels/{id}/messages` | 10 per 10s, burst 5 | sliding window / resource |
| `PATCH /users/@me` | 2 per 60s, hourly 20 | fixed window / user |
| `POST /media/upload` | 10 per 60s, burst 2, hourly 100 | token bucket / user |
| `POST /webhooks` | 5 per 60s, burst 2 | sliding window / user |
| `POST /webhooks/{id}/{token}` | 5 per 2s, burst 5 | token bucket / webhook |

The message-send values are read from `rate_limiting.routes.send_message.requests` and `rate_limiting.routes.send_message.window` (fallbacks `10` and `5.0`). Routes with no explicit entry use `get_default_config()`: `60` requests per `30.0` seconds, burst `10`, sliding window, route scope. That default is a shared, fail-closed constant.

Inspect the active configuration with `get_route_config(route)`, `get_default_config()`, `get_global_limit()`, `get_user_limit()`, `get_ip_limit()`, `get_bot_multiplier()`, and `get_webhook_multiplier()` from `src/core/ratelimit/config.py`.

## How the middleware works

Enforcement lives in `src/core/ratelimit/middleware.py` (the ASGI middleware) and `src/api/middleware/rate_limiting.py` (the API wiring). For each HTTP request:

1.  Requests that are not `http` scope, arrive before `ratelimit.is_setup()`, use the `OPTIONS` method (CORS preflight), or match an excluded path are passed through untouched.
2.  The client IP is resolved with `get_client_ip()` from `src/utils/net.py`. It is trusted-proxy aware: `api.trusted_proxies` (default empty, CIDR entries supported) and `api.trust_x_forwarded_for` (default false) control whether `X-Forwarded-For` is honored. The helper hardens against spoofing by reading every duplicate header in wire order and walking the chain from the rightmost trusted hop. The API layer falls back to the socket peer when no trusted-proxy IP is available. Configure these keys when running behind a reverse proxy, or all clients share the proxy's bucket.
3.  User information is read from `request.state`: user id (resolved with `resolve_credential_principal`, so a bot token uses its own account rather than its owner's quota), `is_bot` (`token_type == "bot"`), `is_admin` (an `admin.*`, `*`, or `admin` permission, or an admin dashboard session id), and `is_internal` (only when set server-side). A valid self-test marker is treated as internal.
4.  `extract_route_info()` canonicalizes the path before it becomes a bucket key: query strings and fragments are stripped, duplicate slashes and trailing slashes are removed, paths are capped at `512` characters, and a custom `api.api_prefix` is normalized back to `/api/v1` so strict route caps still match. Known routes map to patterns such as `POST /auth/login`; unknown routes have ID-like segments collapsed to `{id}`, and beyond `128` distinct unknown routes the key is hashed into one of `16` overflow buckets so attackers cannot grow the keyspace without bound.
5.  `ratelimit.acheck_rate_limit(...)` evaluates the global, user/IP, and route buckets. If the limiter cannot produce a decision (store outage, invalid config, unexpected exception), the middleware fails closed with a store-unavailable result carrying a `60`-second retry window rather than allowing the request.
6.  A denied request returns `429` with rate-limit headers and a JSON body; an allowed request proceeds, with rate-limit headers added when `include_headers_on_success` is enabled (the default in `create_rate_limit_middleware`).

## What clients should expect

Rate limits can be applied globally, per user, per IP, per route, and per resource. Bots and webhooks have their own multiplier rules, and admin/internal bypass behavior is configured by the operator — do not assume it is available to your account.

A `429 Too Many Requests` response has this body shape. `message`, `retry_after`, and `global` are always present; `scope` is added only when the server identifies the limiting route:

```json
{
  "message": "You are being rate limited.",
  "retry_after": 1.234,
  "global": false,
  "scope": "POST /auth/login"
}
```

The response and successful responses carry these headers from `src/core/ratelimit/models.py`:

| Header | Meaning |
|---|---|
| `X-RateLimit-Limit` | Bucket limit. |
| `X-RateLimit-Remaining` | Remaining requests (never below `0`). |
| `X-RateLimit-Reset` | Absolute reset time (Unix seconds). |
| `X-RateLimit-Reset-After` | Seconds until reset. |
| `X-RateLimit-Bucket` | Bucket identifier. |
| `X-RateLimit-Scope` | Scope name. |
| `X-RateLimit-Global` | Present as `true` when the global bucket limited the request. |
| `Retry-After` | Present on denial, integer seconds derived from `retry_after`. |

### Client recommendations

*   Back off on `429`; honor `retry_after` or `Retry-After` instead of retrying immediately, and use exponential backoff for repeated failures.
*   Use pagination and caching to reduce repeated reads.
*   Batch operations where the endpoint supports it.
*   Keep message-send loops and reaction spam within the route limits above; reaction add/remove is capped at one operation per `0.25` seconds.
*   Prefer [gateway events](websocket/close-codes.md) over high-frequency polling.

## Related pages

*   [Rate limiting configuration](deployment/configuration/config-rate-limiting.md)
*   [Authentication](api/authentication.md)
*   [Messages](api/messages.md)
*   [Media](api/media.md)
*   [Webhooks](api/webhooks.md)
*   [Reactions](api/reactions.md)
*   [Errors](errors.md)
