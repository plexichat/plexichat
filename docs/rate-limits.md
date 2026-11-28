# Rate limits

Plexichat enforces rate limits in ASGI middleware on top of the `src.core.ratelimit` package. This page describes the limits clients receive and how the server derives them.

The defaults below come from the `rate_limiting` block in `src/config_defaults.py`, which is merged into runtime configuration at startup. `src/core/ratelimit/config.py` builds the enforcement objects from that runtime configuration, with fallbacks kept aligned to the same defaults. Override any value in `config.yaml`. For the full configuration reference, see [Rate limiting configuration](deployment/configuration/config-rate-limiting.md) and [Default configuration reference](default-config.md).

Setting `rate_limiting.enabled: false` stops the rate-limit middleware from being added to the app, so no request is limited. Keep it enabled in production.

## Default limits

A bucket's effective capacity is `requests + burst`. The secondary `hourly_limit` and `daily_limit` ceilings are evaluated in the same atomic operation as the short window, so a client can be denied by an hourly cap even while its per-minute budget remains.

| Layer | Requests | Window | Burst | Secondary ceilings | Algorithm | Bucket key |
|---|---|---|---|---|---|---|
| Global | 25000 | 60 s | 5000 | none | Token bucket | `global:u:{user_id}` or `global:ip:{ip}` |
| Per user | 10000 | 60 s | 2500 | 300000/hour, 5000000/day | Sliding window | `user:u:{user_id}` |
| Per IP | 5000 | 60 s | 1500 | 150000/hour, 1000000/day | Sliding window | `ip:ip:{ip}` |

The global layer is a backstop evaluated on every request, but it is **not a single shared counter**: its bucket is keyed by the authenticated user, or by the client IP when the request is unauthenticated. An authenticated request is charged to the user; rotating `X-Forwarded-For` cannot move it to a fresh bucket.

```yaml
# config.yaml
rate_limiting:
  enabled: true
  global:
    requests: 25000
    window_seconds: 60.0
    burst: 5000
  user:
    requests: 10000
    window_seconds: 60.0
    burst: 2500
    hourly_limit: 300000
    daily_limit: 5000000
  ip:
    requests: 5000
    window_seconds: 60.0
    burst: 1500
    hourly_limit: 150000
    daily_limit: 1000000
```

Per-IP limits apply to unauthenticated traffic (login, registration, password reset, static assets) and as an additional layer for authenticated requests when no user principal is available. Configure `api.trusted_proxies` and `api.trust_x_forwarded_for` when running behind a reverse proxy; otherwise every request appears to come from the proxy IP and shares one IP bucket. See [API and server configuration](deployment/configuration/config-api.md).

## Multipliers and bypass

```yaml
rate_limiting:
  bot_multiplier: 1.5
  webhook_multiplier: 1.0
  admin_bypass: true
  internal_bypass: true
```

| Field | Default | Effect |
|---|---|---|
| `bot_multiplier` | `1.5` | Scales the selected **route** configuration for bot requests on the routes in `BOT_HIGHER_LIMIT_ROUTES` in `src/core/ratelimit/config.py`. |
| `webhook_multiplier` | `1.0` | Scales the selected **route** configuration for webhook requests. |
| `admin_bypass` | `true` | Requests identified as admin bypass limiting. |
| `internal_bypass` | `true` | Requests identified as internal bypass limiting. |

`RateLimitConfig.with_multiplier()` scales `requests`, `burst`, and any hourly/daily limits together. These multipliers apply to per-route limits; the global, per-user, and per-IP buckets described above are not scaled by them. The startup initializer passes the configured multipliers to `ratelimit.setup()`.

Bypass decisions live in `src/core/ratelimit/manager/bypass.py` and fail closed: if the config cannot be read or a custom `bypass_check` hook raises, the request is limited rather than let through. Internal status is only trusted when set server-side — either from `request.state.is_internal` or by presenting the configured `rate_limiting.bypass_secret` in the `X-RateLimit-Bypass` header, compared in constant time over UTF-8 bytes. Do not expose that secret to clients. A custom bypass hook can be installed with `ratelimit.setup(bypass_check=...)` or `ratelimit.set_bypass_check(...)`.

For bot tokens, the bucket principal is the bot's own account id (`account_id`), not the human owner's `user_id`. If a bot credential has no distinct, valid account id, the request falls back to the IP principal instead of charging the owner.

## Route and resource limits

The middleware resolves each request to a canonical `"METHOD /path"` pattern and then looks up `DEFAULT_ROUTE_LIMITS` in `src/core/ratelimit/config.py`. Routes with no specific entry use `get_default_config()`: 60 requests per 30 seconds, burst 10, sliding window, route scope.

| Route | Limit | Window | Burst | Scope / algorithm |
|---|---|---|---|---|
| `POST /auth/login` | 5 | 60 s | 0 | Route / fixed window (hourly 20) |
| `POST /auth/register` | 3 | 60 s | 0 | Route / fixed window (hourly 10, daily 20) |
| `POST /auth/2fa/*` | 5 | 60 s | 0–2 | Route / fixed or sliding window |
| `POST /channels/{id}/messages` | 10 | 5 s | 5 | Resource / token bucket |
| `PUT`/`DELETE` message reactions | 1 | 0.25 s | 1 | Resource / token bucket |
| `POST /media/upload` | 10 | 60 s | 2 | User / token bucket (hourly 100) |
| `POST /webhooks/{id}/{token}` | 5 | 2 s | 5 | Webhook / token bucket |
| `static_client:html` | 300 | 60 s | 100 | IP / sliding window (hourly 6000) |
| `static_client:assets` | 5000 | 60 s | 1000 | IP / token bucket (hourly 180000) |

`POST /channels/{id}/messages` is read from `rate_limiting.routes.send_message.requests` and `.window` with code fallbacks of 10 and 5.0. The static-client limits are fully configurable under `rate_limiting.routes.static_client_html` and `rate_limiting.routes.static_client_assets`. Webhook delivery also checks a channel-wide bucket (`DEFAULT_WEBHOOK_CHANNEL_LIMIT`: 30 requests per 60 seconds, burst 10) when a channel id is available.

Use `get_route_config(route)` and `get_default_config()` from `src.core.ratelimit` to inspect the active route configuration.

Unknown paths are bounded: query strings and fragments are stripped, numeric/UUID/long-hex path segments collapse to `{id}`, paths are capped at 512 characters, and beyond 128 distinct unknown routes the remainder hash into 16 overflow buckets. This prevents a client from minting a fresh bucket per URL. See `src/core/ratelimit/middleware.py` and `src/core/ratelimit/manager/route_keys.py`.

## How a check works

`RateLimitManager.check_rate_limit()` (and its awaitable counterpart `acheck_rate_limit()`) runs the same sequence for both the blocking and event-loop paths:

1. Normalize the cost, the principal, the resource/webhook ids, and the route string. Malformed ids are rejected or reduced to a shared, bounded bucket rather than creating fresh keys.
2. Evaluate the bypass decision first. A bypass never touches storage.
3. Check the global bucket, keyed by user or IP.
4. Check the per-user bucket (authenticated) or per-IP bucket (unauthenticated).
5. Check the route/resource/webhook bucket selected by the route configuration. Webhook routes also check the channel-wide bucket.
6. Each bucket read-modify-write runs inside the backend's per-key lock. The first denial is returned; if all buckets allow, the most specific result supplies the response headers.

Key generation in `src/core/ratelimit/manager/keys.py` escapes `:` and `%` inside components, caps the route component at 256 characters and other components at 64 (total 288), and hashes overlong values with a SHA-256 prefix. The `X-RateLimit-Bucket` header exposes only a short, non-reversible hash of the key.

The default storage backend is `MemoryStorage`, which is per-process. The server selects `ValkeyStorage` when Valkey is available, otherwise `DatabaseStorage` when a database is configured, and warns about per-worker counter divergence when it must fall back to memory. Both distributed backends ship with the module and keep bucket mutations atomic across workers. Use the `a*` methods (`acheck_rate_limit`, `aincrement_custom_usage`, and so on) on the event loop; the ASGI middleware and the `@rate_limit` decorator already do this.

## Responses and headers

A limited request returns `429 Too Many Requests` with a JSON body assembled by `RateLimitResult.response_body`:

```json
{
  "message": "You are being rate limited.",
  "retry_after": 4.567,
  "global": false,
  "scope": "route"
}
```

`retry_after` is the number of seconds until the bucket is expected to have capacity; `global` is true only for the global bucket; `scope` is the bucket type that denied the request (for example `user`, `ip`, `route`, `resource`, `webhook`, `channel_webhook`, or `store`).

Every result carries these headers:

| Header | Meaning |
|---|---|
| `X-RateLimit-Limit` | Effective capacity (`requests + burst`) |
| `X-RateLimit-Remaining` | Requests remaining, never negative |
| `X-RateLimit-Reset` | Unix timestamp when the bucket resets |
| `X-RateLimit-Reset-After` | Seconds until reset |
| `X-RateLimit-Bucket` | Short bucket identifier |
| `X-RateLimit-Scope` | Bucket scope that produced the result |
| `Retry-After` | Present on denials; whole seconds to wait |
| `X-RateLimit-Global` | `true` only when the global bucket is hit |

Rate-limit headers are also added to successful responses by default; set `include_headers_on_success=False` on the middleware to disable that. `OPTIONS` requests (CORS preflight) and explicitly excluded paths are not limited.

### Fail closed

The limiter never converts an infrastructure failure into an unlimited pass-through. If a storage operation raises, or a backend returns without confirming that the mutation ran, the check becomes a denial with `scope: "store"`, `remaining: 0`, and `Retry-After: 60`. Bypass-hook and config-read failures likewise disable the bypass. `ratelimit.setup()` also refuses a later call that would downgrade an already-configured distributed backend to `MemoryStorage`.

## Client guidance

A runnable retry loop in the standard library:

```python
import json
import time
import urllib.request
import urllib.error

url = "https://example.invalid/api/v1/channels/123/messages"

for attempt in range(5):
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(resp.status, json.load(resp))
            break
    except urllib.error.HTTPError as err:
        if err.code != 429:
            raise
        body = json.load(err)
        # Prefer the server's hint, then fall back to exponential backoff.
        wait = float(body.get("retry_after") or 2 ** attempt)
        print(f"rate limited ({body.get('scope')}); sleeping {wait:.3f}s")
        time.sleep(wait)
```

Other recommendations:

* Honor `Retry-After` and `X-RateLimit-Reset-After`; add jitter when many clients retry together.
* Treat `429` as a signal to slow down, not as an invitation to retry immediately.
* Use pagination, caching, and batching where the API supports them.
* Prefer gateway events over high-frequency polling. See [WebSocket close codes](websocket/close-codes.md).
* Keep message-send and reaction loops within the per-route budgets in the table above. See [Messages](api/messages.md) and [Reactions](api/reactions.md).
* Use each bot's own credentials so it is charged to its own account, not its owner.

## Related pages

* [Rate limiting configuration](deployment/configuration/config-rate-limiting.md)
* [API and server configuration](deployment/configuration/config-api.md)
* [Configuration](configuration.md)
* [Default configuration reference](default-config.md)
