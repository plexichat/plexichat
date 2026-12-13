# Webhooks

Plexichat webhooks are bound to a single channel. There are two directions to keep distinct:

- **Incoming webhooks** — create and manage a channel-bound webhook through the REST API, then `POST` to its execution URL to place a message in that channel. The token in the URL is the credential; no `Authorization` header is used on execution.
- **Outbound event delivery** — Plexichat signs event payloads with the webhook's Ed25519 keypair, POSTs them to an endpoint, and retries failures with backoff. This delivery path is driven by the server's background worker; there is no REST endpoint for subscribing an external URL.

Source of truth for this page: `src/api/routes/webhooks.py`, `src/api/schemas/webhooks.py`, `src/api/routes/channels/webhooks.py`, `src/api/routes/servers/webhooks.py`, and `src/core/webhooks/`.

## Base URLs and prefix

| Environment | Base URL |
|---|---|
| Production | `https://api.plexichat.com/api/v1` |
| Development | `http://localhost:8000/api/v1` |

The `/api/v1` prefix comes from `api.api_prefix` (default `/api/v1`; `src/api/config.py`, `src/config_defaults.py`). Every path below is relative to the base URL.

## Authentication, permissions, and scopes

Management endpoints (`POST /webhooks`, `GET/PATCH/DELETE /webhooks/{webhook_id}`, token regeneration, and the two listing endpoints) require a **user** bearer token:

```http
Authorization: Bearer <user_token>
```

- Bot credentials are rejected with `403` and `{"error":{"code":403,"message":"A user token is required for this endpoint"}}` (`require_user_token` in `src/api/routes/users/helpers.py`). A bot token's `user_id` is its human owner, so bot credentials are not accepted for these human-account routes.
- Management is authorized with the **server-scoped** permission `webhooks.manage` (`src/core/webhooks/manager/permission.py`). Creating, viewing, updating, moving, deleting, and rotating a webhook all require it. A channel-scoped grant is deliberately not accepted for these operations, and the check fails closed if the servers module is unavailable.
- The OAuth scope catalog defines `webhook.incoming` ("Create webhooks in channels you manage"; `src/core/applications/oauth/scopes.py`, see [OAuth scopes](../oauth-scopes.md)). The REST management endpoints below still enforce `webhooks.manage` on the authenticated user.
- Webhook changes are broadcast to gateway clients as `WEBHOOKS_UPDATE`, which requires the `GUILD_WEBHOOKS` intent (`1 << 5`); see [Gateway events](../websocket/events.md) and [Gateway intents](../websocket/intents.md).
- Execution (`POST /webhooks/{webhook_id}/{token}`) needs no bearer token: the webhook token in the path is the credential. A token alone is not always sufficient — see [Signed deliveries](#signed-deliveries).

See [Authentication](authentication.md) for how to obtain a user token.

## Response envelopes

Errors use the standard envelope (`src/api/schemas/common.py`); `code` mirrors the HTTP status:

```json
{"error": {"code": 400, "message": "Invalid webhook ID"}}
```

Successful deletes and unsigned executions use `SuccessResponse`:

```json
{"success": true, "message": null}
```

## Webhook object

```json
{
  "id": "123456789012345678",
  "channel_id": "123456789012345678",
  "server_id": "987654321098765432",
  "creator_id": "234567890123456789",
  "name": "My Webhook",
  "avatar_url": "https://cdn.example.com/avatars/webhook.png",
  "token": "webhook.123456789012345678.SGVsbG8...",
  "url": "/webhooks/123456789012345678/webhook.123456789012345678.SGVsbG8...",
  "require_signed_deliveries": false,
  "created_at": 1704067200000
}
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Snowflake ID, serialized as a decimal string ([Data types](../data-types.md)) |
| `channel_id` | string | Channel the webhook posts to |
| `server_id` | string | Server that owns the channel |
| `creator_id` | string | User who created the webhook |
| `name` | string | 1–80 characters; HTML tags and `javascript:` are stripped on write |
| `avatar_url` | string or null | Absolute `http`/`https` URL, at most 2048 characters; private/loopback targets and embedded credentials are rejected |
| `token` | string or null | Present **only** on create and on token regeneration; otherwise `null` |
| `url` | string or null | Relative execution path `/webhooks/{id}/{token}`; present with the token only |
| `require_signed_deliveries` | boolean | When `true`, unsigned executions are rejected even with a valid token |
| `created_at` | integer | Creation time in **milliseconds** since the Unix epoch |

Listing endpoints (`GET /channels/{channel_id}/webhooks`, `GET /servers/{server_id}/webhooks`) return a reduced form of this object: `id`, `channel_id`, `server_id`, `creator_id`, `name`, `avatar_url`, `created_at`. They never return `token`, `url`, or `require_signed_deliveries`.

### Limits and defaults

| Limit | Default | Source |
|---|---|---|
| Webhooks per channel | 10 | `webhooks.max_webhooks_per_channel` |
| Webhooks per server | 50 | `webhooks.max_webhooks_per_server` |
| Webhook name | 80 characters | `WEBHOOK_NAME_MAX_LENGTH` |
| Username override | 80 characters | `USERNAME_OVERRIDE_MAX_LENGTH` |
| Message content | 2000 characters | `webhooks.max_message_length` |
| Embeds per message | 10 | `webhooks.max_embeds_per_message` |
| Avatar URL | 2048 characters | request schemas |
| Execution rate limit | 30 requests/minute per webhook | `webhooks.rate_limit_per_minute` |
| Raw path/query IDs | at most 32 digits | `MAX_WEBHOOK_ID_LENGTH` |

Configuration keys are under `webhooks:` in the server config; see [Configuration](../configuration.md) and [Default configuration](../default-config.md).

## Create a webhook

`POST /api/v1/webhooks`

Creates a webhook in a channel. Only this response and token regeneration include `token` and `url`; store them securely because later reads omit them.

**Headers**: `Authorization: Bearer <user_token>`, `Content-Type: application/json`

**Body**

| Field | Type | Required | Description |
|---|---|---|---|
| `channel_id` | string | Yes | Snowflake ID of the target channel |
| `name` | string | Yes | 1–80 characters |
| `avatar_url` | string | No | Absolute `http`/`https` URL, ≤2048 characters |
| `require_signed_deliveries` | boolean | No | Default `false`; require a valid Ed25519 signature on every execution |

```bash
curl -X POST http://localhost:8000/api/v1/webhooks \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "channel_id": "123456789012345678",
    "name": "My Webhook",
    "avatar_url": "https://cdn.example.com/avatars/webhook.png",
    "require_signed_deliveries": false
  }'
```

**Response `200 OK`**: a [webhook object](#webhook-object) with `token` and `url` populated.

| Status | Message | Cause |
|---|---|---|
| `400` | `Invalid channel ID` / `Invalid webhook name, avatar or limit reached` | Malformed channel ID, invalid name/avatar, or a 10-per-channel / 50-per-server cap reached |
| `401` | Auth error from the middleware | Missing or invalid user token |
| `403` | `A user token is required for this endpoint` / `Permission denied` | Bot credential, or missing `webhooks.manage` |
| `404` | `Channel not found` | Channel does not exist |
| `500` | `Internal server error` | Unexpected error |

Creating a webhook emits `WEBHOOKS_UPDATE` for its server and channel.

## Get a webhook

`GET /api/v1/webhooks/{webhook_id}`

Returns the webhook without its token.

```bash
curl http://localhost:8000/api/v1/webhooks/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

**Response `200 OK`**: a [webhook object](#webhook-object) with `token: null` and `url: null`.

| Status | Message | Cause |
|---|---|---|
| `400` | `Invalid webhook ID` | ID is not a positive decimal snowflake (≤32 digits) |
| `401` | Auth error | Missing or invalid user token |
| `403` | `Permission denied` | Missing `webhooks.manage` |
| `404` | `Webhook not found` | No such webhook |

## List webhooks

### By channel

`GET /api/v1/channels/{channel_id}/webhooks`

| Query parameter | Type | Description |
|---|---|---|
| `limit` | integer | 1–200 |
| `offset` | integer | 0–100000 |
| `sort` | string | One of `created_at`, `name`, `id` (≤32 characters) |
| `order` | string | `asc` or `desc` (≤16 characters) |

```bash
curl "http://localhost:8000/api/v1/channels/123456789012345678/webhooks?limit=25&offset=0" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

**Response `200 OK`**: a JSON array of reduced webhook objects. Errors: `400 Invalid channel ID`, `401` auth error, `403 Channel access denied` / `Access denied`, `404 Channel not found`.

### By server

`GET /api/v1/servers/{server_id}/webhooks`

```bash
curl http://localhost:8000/api/v1/servers/987654321098765432/webhooks \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

**Response `200 OK`**: a JSON array of reduced webhook objects. Errors: `400 Invalid server ID`, `401` auth error, `403 Access denied`, `404 Server not found`.

## Update a webhook

`PATCH /api/v1/webhooks/{webhook_id}`

| Field | Type | Description |
|---|---|---|
| `name` | string | New name, 1–80 characters |
| `avatar_url` | string | New URL; an empty string clears the avatar |
| `channel_id` | string | Move to another channel **on the same server** |
| `require_signed_deliveries` | boolean | Toggle signed-delivery enforcement |

```bash
curl -X PATCH http://localhost:8000/api/v1/webhooks/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "Renamed Webhook", "require_signed_deliveries": true}'
```

**Response `200 OK`**: the updated [webhook object](#webhook-object) with `token: null`. The update emits `WEBHOOKS_UPDATE`.

| Status | Message | Cause |
|---|---|---|
| `400` | `Invalid webhook ID` / `Invalid webhook name or avatar` | Malformed ID, invalid name/avatar, or over a limit |
| `403` | `Permission denied` | Missing `webhooks.manage`, or a cross-server move was attempted |
| `404` | `Webhook not found` / `Webhook or channel not found` | Webhook or target channel missing |

## Rotate the token

`POST /api/v1/webhooks/{webhook_id}/regenerate-token`

Generates a fresh token and invalidates the old one immediately. The response includes the new `token` and `url`; update every caller that holds the old value. Because this rotation mints and returns a fresh bearer secret, it requires a fresh current-password step-up: send `confirm_password` in the JSON body. A missing or wrong confirmation is refused with `401 Step-up authentication required` before any rotation happens.

```bash
curl -X POST http://localhost:8000/api/v1/webhooks/123456789012345678/regenerate-token \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm_password": "YOUR_CURRENT_PASSWORD"}'
```

**Response `200 OK`**: a [webhook object](#webhook-object) with the new `token` and `url`.

Errors: `400 Invalid webhook ID`, `401` auth error or step-up required, `403 Permission denied`, `404 Webhook not found`.

Token format is `webhook.{webhook_id}.{random_secret}`; the secret is 48 random bytes encoded with `secrets.token_urlsafe`, and only its SHA-256 hash is stored (`src/core/webhooks/manager/token.py`). On execution, the bare secret is also accepted and formatted with the webhook ID before verification.

This rotates the **bearer token only**. The Ed25519 signing keypair is separate: in-process callers can call `webhooks.rotate_signing_key(webhook_id, user_id)` (`src/core/webhooks/__init__.py`). That swap updates the public and encrypted private keys atomically, discards the retired key without a grace window, and clears captured signing headers on still-claimable queue rows so retries are re-signed. There is no HTTP route for signing-key rotation.

## Delete a webhook

`DELETE /api/v1/webhooks/{webhook_id}`

Deletes the webhook, its message-tracking rows, and every queued outbound delivery for it (so a deleted webhook cannot drain pre-captured deliveries).

```bash
curl -X DELETE http://localhost:8000/api/v1/webhooks/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

**Response `200 OK`**:

```json
{"success": true, "message": null}
```

Errors: `400 Invalid webhook ID`, `401` auth error, `403 Permission denied`, `404 Webhook not found`. Deletion emits `WEBHOOKS_UPDATE` with the server/channel scope captured before the row was removed.

## Execute a webhook

`POST /api/v1/webhooks/{webhook_id}/{token}`

Posts a message into the webhook's channel. The path `token` may be the full `webhook.{id}.{secret}` value or the bare secret. No `Authorization` header is required.

**Path parameters**

| Field | Type | Description |
|---|---|---|
| `webhook_id` | string | Snowflake ID |
| `token` | string | Token from create or regeneration |

**Query parameters**

| Field | Type | Description |
|---|---|---|
| `wait` | boolean | Default `false`: return `{"success":true,"message":null}` immediately. `true`: return the created message |
| `thread_id` | string | Optional thread ID; a query value wins over a body value. The literal string `null` is treated as absent |

**Headers** (optional unless signed delivery is required)

| Header | Description |
|---|---|
| `X-Plexichat-Signature` | Base64 Ed25519 signature; must be supplied together with the timestamp |
| `X-Plexichat-Timestamp` | Canonical decimal millisecond timestamp used in the signature |

**Body**

| Field | Type | Required | Description |
|---|---|---|---|
| `content` | string | No* | 0–2000 characters |
| `username` | string | No | Override display name, ≤80 characters |
| `avatar_url` | string | No | Override avatar, absolute `http`/`https` URL |
| `embeds` | array | No | Up to 10 embed objects |
| `thread_id` | string | No | Snowflake ID of a thread in the webhook's channel |

\* At least one of `content` or `embeds` is required.

```bash
curl -X POST "http://localhost:8000/api/v1/webhooks/123456789012345678/webhook.123456789012345678.SGVsbG8...?wait=true" \
  -H "Content-Type: application/json" \
  -d '{
    "content": "Hello from a webhook!",
    "username": "Deploy Bot",
    "avatar_url": "https://cdn.example.com/custom-avatar.png"
  }'
```

To post into a thread, add `?thread_id=234567890123456789`. If that ID resolves to a channel, it must belong to the webhook's own channel and server or execution is rejected; an ID that resolves to no channel does not redirect the message.

**Response `200 OK` (`wait=false`)**

```json
{"success": true, "message": null}
```

**Response `200 OK` (`wait=true`)**

```json
{
  "id": "345678901234567890",
  "webhook_id": "123456789012345678",
  "channel_id": "123456789012345678",
  "content": "Hello from a webhook!",
  "username": "Deploy Bot",
  "avatar_url": "https://cdn.example.com/custom-avatar.png",
  "created_at": 1704067200000
}
```

`created_at` is in milliseconds. The response does not include embeds or thread ID.

| Status | Message | Cause |
|---|---|---|
| `400` | `Invalid webhook ID` / `Invalid thread ID` / `Invalid request` / `Invalid webhook execution request` | Malformed IDs, empty message, invalid embeds, or invalid thread target |
| `401` | `Incomplete webhook signature headers` / `Invalid webhook signature` / `This webhook requires signed deliveries` / `Invalid webhook token` | Signature pair incomplete, signature invalid, unsigned delivery refused, or bad token |
| `404` | `Webhook not found` | Unknown webhook |
| `429` | `Rate limit exceeded` (`Retry-After: 60`) | More than 30 executions in the 60-second window |
| `500` | `Internal server error` | Unexpected error |

Execution also re-checks that the creator's account is active and still a member of the server, and that the channel/server have not been deleted; a revoked creator or deleted target is refused even when the token hash matches.

## Signed deliveries

Each webhook gets an Ed25519 keypair at creation time. The public key is stored in `webhook_webhooks signing_key_public`; the private key is stored encrypted. The HTTP API never returns the private key, so signing is done by in-process callers through `webhooks.sign_payload(webhook_id, payload)` (`src/core/webhooks/__init__.py`).

**Signature construction** (`src/core/webhooks/manager/signature.py`, `src/core/webhooks/canonical.py`):

1. Canonicalize the payload as compact JSON with sorted keys: `json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")`.
2. Sign the bytes `b"v1." + str(timestamp_ms).encode() + b"." + canonical_bytes` with the webhook's Ed25519 private key.
3. Send `X-Plexichat-Signature: <base64 signature>` and `X-Plexichat-Timestamp: <decimal milliseconds>`.

For `POST /webhooks/{id}/{token}`, the signed payload is exactly the execution body's canonical form:

```json
{
  "avatar_url": null,
  "content": "Hello from a webhook!",
  "embeds": null,
  "thread_id": null,
  "username": "Deploy Bot"
}
```

`thread_id` is normalized to its decimal string (or `null`) before signing, regardless of whether it came from the query string or the body.

In-process signing example:

```python
from src.core import webhooks

payload = {
    "content": "Hello from a webhook!",
    "username": "Deploy Bot",
    "avatar_url": None,
    "embeds": None,
    "thread_id": None,
}
headers = webhooks.sign_payload(123456789012345678, payload)
# {"X-Plexichat-Signature": "...", "X-Plexichat-Timestamp": "1704067200000"}
```

Verification rules:

- Both headers must be present together. Supplying only one yields `401 Incomplete webhook signature headers` — the request is never silently downgraded to token-only auth.
- The timestamp must be an ASCII decimal millisecond value without leading zeros and within ±5 minutes (`WEBHOOK_REPLAY_WINDOW_SECONDS = 300`) of the server clock. Older, re-encoded, or malformed values are rejected.
- A decoded signature must be exactly 64 bytes; base64 may use the standard or URL-safe alphabet.
- A `(webhook_id, signature)` pair is single-use inside the replay window; replays are cached for 2× the window plus a 60-second margin (660 seconds).
- With a signature present, a bad signature returns `401 Invalid webhook signature` — even if `require_signed_deliveries` is `false`.
- Without signature headers, the server reads `require_signed_deliveries`. If it is `true` — or the record cannot be read — the request is rejected with `401 This webhook requires signed deliveries`. Only an explicitly readable `false` permits unsigned, token-only execution.

## Gateway event

Create, update, and delete operations emit `WEBHOOKS_UPDATE` (`src/core/events/types.py`, `src/core/events/gateway_emit.py`). Clients need the `GUILD_WEBHOOKS` intent (`1 << 5`) to receive it. Example dispatch payload:

```json
{
  "guild_id": "987654321098765432",
  "channel_id": "123456789012345678"
}
```

`channel_id` is `null` when no channel scope is available. See [Gateway events](../websocket/events.md) for the envelope and [Gateway intents](../websocket/intents.md) for the intent bit.

## Outbound delivery and retries

Outbound deliveries are queued in `webhook_retry_queue` and drained by `WebhookDeliveryJob`, a daemon thread started by the server (`src/server/initializer.py`). Each queued row records `webhook_id`, an `event_type` string supplied by the enqueuing component (for example `message.created`), the canonical payload JSON, the validated endpoint URL, signing headers, and attempt counters. There is no public REST endpoint for creating or inspecting these rows; [Operations](../admin/operations.md) describes the monitoring counters.

Receiver-facing behavior:

- The POST body is the same compact, key-sorted JSON covered by the signature. Snowflake IDs are serialized as decimal strings so JavaScript receivers do not lose precision.
- The endpoint URL is validated against SSRF rules at enqueue time and again at delivery; connections are pinned to the validated IP with the original hostname in `Host`/TLS SNI. Up to 3 redirects are followed, each re-validated. Credential, proxy, and hop-by-hop headers are stripped; the transport sets `Host`, `Content-Type`, and `Content-Length`. Payloads larger than 1 MiB are refused.
- Signing headers are `X-Plexichat-Signature` and `X-Plexichat-Timestamp` as described above. Captured headers older than 5 minutes (for example on a delayed retry) are re-signed with a fresh timestamp so receivers do not reject them as replays.
- Any `2xx` response marks the row `delivered`. Other status codes and transport errors mark it `retrying` and schedule another attempt.

Retry policy (`src/core/webhooks/retry.py`):

| Setting | Value |
|---|---|
| Maximum attempts | 5 (`MAX_RETRIES`, not a config key) |
| Backoff | `min(1000 ms × 2^attempt, 60000 ms)` plus 0–500 ms jitter |
| Terminal state | `dead_letter` after the attempt budget or the 24-hour `RETRY_WINDOW_MS` |
| Manual retry | Resets `attempt_count` to 0, drops stale captured signature headers, requeues as `retrying` |
| Cleanup | Delivered/dead-letter rows older than 24 hours are deleted; stale `delivering` claims are returned to `pending` |

Worker settings are under `webhooks:`: `delivery_interval_seconds` (default `30`; `<= 0` disables the worker; capped at 86400) and `delivery_concurrency` (default `8`, capped at `16`). Deleting a webhook removes all of its queued rows so no in-flight delivery survives revocation.

## Related pages

- [API overview](README.md) and [API index](index.md)
- [Authentication](authentication.md)
- [Messages](messages.md)
- [Gateway events](../websocket/events.md) and [Gateway intents](../websocket/intents.md)
- [OAuth scopes](../oauth-scopes.md)
- [Configuration](../configuration.md) and [Default configuration](../default-config.md)
- [Rate limits](../rate-limits.md) and [Operations](../admin/operations.md)
