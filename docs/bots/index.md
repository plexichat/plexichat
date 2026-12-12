# Bot development

Bots are automated accounts that use the same REST API and WebSocket gateway as human users. This guide describes what the server actually implements, with source references so you can verify each claim against the code.

## Before you start

- The gateway is a WebSocket endpoint at `/gateway` (`src/api/websocket/gateway.py`, `gateway_endpoint`). In development use `ws://localhost:8000/gateway`; in production use `wss://<your-host>/gateway`. The path is `/gateway`, **not** `/ws`.
- REST paths in this guide are relative to the API prefix, which defaults to `/api/v1` (`src/config_defaults.py`, `api.api_prefix`). So `POST /applications` means `POST /api/v1/applications`.
- Errors use the standard envelope (`src/api/schemas/common.py`, `ErrorResponse`): `{"error":{"code":400,"message":"..."}}`. The `code` mirrors the HTTP status.
- Snowflake IDs are serialized as decimal strings in JSON. Treat them as opaque strings; a JSON number loses precision past `2**53`.

## Create an application and its bot

### 1. Create the application

`POST /applications` requires a **user** bearer token (`Authorization: Bearer <user_token>`), not a bot token. On success it returns `201 Created` with an `ApplicationResponse`.

```bash
curl -i -X POST http://localhost:8000/api/v1/applications \
  -H "Authorization: Bearer YOUR_USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My Awesome Bot",
    "description": "A bot that does awesome things",
    "bot_public": true,
    "bot_require_code_grant": false
  }'
```

Example `201` response (fields from `ApplicationResponse`, `src/api/routes/applications.py`):

```json
{
  "id": "123456789012345678",
  "owner_id": "111222333444555666",
  "name": "My Awesome Bot",
  "description": "A bot that does awesome things",
  "icon_emoji": null,
  "icon_url": null,
  "bot_id": null,
  "bot": false,
  "bot_public": true,
  "capabilities": null,
  "allowed_scopes": [],
  "created_at": 1704067200
}
```

Notes grounded in `CreateApplicationRequest` / the create handler (`src/api/routes/applications.py`):

- Request fields: `name`, optional `description`, `icon_emoji`, `redirect_uris`, `allowed_scopes`, `bot_public`, `bot_require_code_grant`. `redirect_uris` is validated as an OAuth callback allow-list but is never echoed in the response.
- `bot_id` is `null` and `bot` is `false` until you create the bot account below.
- Errors: `400` `{"error":{"code":400,"message":"Application limit reached"}}` or `"Invalid application name"`; `401` invalid token; `500` internal error.
- Rotate the client secret with `POST /applications/{application_id}/regenerate-secret`, which returns `{"secret":"..."}`. Because this rotation mints and returns a fresh bearer secret, it requires a fresh current-password step-up: send `confirm_password` in the JSON body. A missing or wrong confirmation is refused with `401 Step-up authentication required` before any rotation happens.

### 2. Create the bot account and obtain its token

`POST /applications/{application_id}/bot` requires a user bearer token. A single call creates the bot user **and** returns its token; there is no separate "generate token" endpoint. The response is `201 Created` with `BotTokenResponse` (`token`, `bot_id`).

```bash
curl -i -X POST http://localhost:8000/api/v1/applications/123456789012345678/bot \
  -H "Authorization: Bearer YOUR_USER_TOKEN"
```

```json
{"token":"bot_token_here","bot_id":"987654321098765432"}
```

Store the token securely: it is a long-lived bearer credential delegated by your account. Outcomes (`src/api/routes/applications.py`, `create_bot`):

- `400` — a bot already exists for this application: `{"error":{"code":400,"message":"A bot already exists for this application. Use the settings page to manage it."}}`
- `401` / `403` / `404` — authentication, ownership, or application missing (`"Resource not found"`)
- `409` `"Bot username already taken"`
- `429` `"Bot limit exceeded"`
- `500` internal error

After creation, `GET /applications/{application_id}` reports `bot_id` set and `bot: true`.

## Authenticate as a bot

For REST calls, send the bot token with the `Bot` scheme:

```http
Authorization: Bot bot_token_here
```

Human sessions use `Authorization: Bearer <token>`. Both schemes are accepted by the middleware (`src/api/middleware/authentication.py`). Many owner-scoped endpoints explicitly reject bot credentials through `require_user_token`; use a user token to manage applications and bot installations, and a bot token only for actions the bot itself performs.

For the gateway, put the **bare** token in the IDENTIFY `token` field — no `Bot ` prefix. The gateway validates it with `validate_ticket` (`src/api/websocket/boundaries.py`), whose pattern `^[A-Za-z0-9._~+/:=@-]+$` disallows spaces; a prefixed value is rejected with close code `4004`.

## Choose a delivery method

### WebSocket gateway (real-time)

Use the gateway when you need low latency, all subscribed events, or the ability to initiate messages at any time.

- Pros: real-time dispatch of subscribed events, bidirectional, low latency.
- Cons: persistent connection, you own reconnection and state, higher resource use.

### Webhooks

Inbound webhooks that post messages *into* Plexichat are implemented; see the [Webhooks API](../api/webhooks.md). Outbound application webhook delivery (Plexichat → your endpoint) is **not implemented**: there is no `POST /api/v1/applications/{id}/webhooks` route to create or manage deliveries. Treat outbound delivery as roadmap.

## Connect to the gateway

1. Open `ws://localhost:8000/gateway` (or `wss://` in production).
2. The server sends `HELLO` (`op: 10`) with `d.heartbeat_interval` in **milliseconds** (`GatewayDispatcher.send_hello`, `src/api/websocket/dispatcher.py`; default `websocket.heartbeat_interval_ms` is `45000`, `src/config_defaults.py`).
3. Send `IDENTIFY` (`op: 2`). Fields (`src/api/websocket/handlers/connection.py`): `token` (bare bot token, 1–4096 chars), `intents` (integer bitmask, defaults to `DEFAULT_INTENTS`), and `properties` (`os`, `browser`, `device`). Success returns a `DISPATCH` (`op: 0`) with `t: "READY"` and a session id.
4. Send `HEARTBEAT` (`op: 1`) periodically; the server replies `HEARTBEAT_ACK` (`op: 11`). Two missed heartbeat windows cause `SESSION_TIMED_OUT` close code `4009` (`_heartbeat_monitor`, `src/api/websocket/gateway.py`).
5. Events arrive as `DISPATCH` (`op: 0`) with `t` (event name) and `d` (payload).

Runnable Node.js client (requires `npm install ws` and Node 18+ for `fetch`):

```javascript
const WebSocket = require('ws');

const ws = new WebSocket('ws://localhost:8000/gateway');
const token = process.env.BOT_TOKEN;   // bare token, no "Bot " prefix
const intents = 3178237;               // DEFAULT_INTENTS (see Intents)

ws.on('open', () => {
  ws.send(JSON.stringify({
    op: 2,
    d: {
      token,
      intents,
      properties: { os: 'linux', browser: 'example-bot', device: 'server' }
    }
  }));
});

ws.on('message', (raw) => {
  const payload = JSON.parse(raw);
  if (payload.op === 10) {
    const interval = payload.d.heartbeat_interval || 45000;
    const timer = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ op: 1 }));
    }, interval);
    ws.on('close', () => clearInterval(timer));
  }
  if (payload.op === 0 && payload.t === 'MESSAGE_CREATE') {
    console.log('message:', payload.d);
  }
  if (payload.op === 7) {
    // RECONNECT: reopen and RESUME (op 6) with session id + seq, or re-identify.
  }
  if (payload.op === 9) {
    // INVALID_SESSION: drop the cached session and re-identify.
  }
});
```

Gateway close codes are defined in `src/api/websocket/opcodes.py` (`GatewayCloseCode`), including `4004` authentication failed, `4008` rate limited, `4009` session timed out, `4013` invalid intents, `4014` disallowed intents, and `4019` message too big. See the [connection guide](../websocket/connection.md) and [close codes](../websocket/close-codes.md).

## Intents

Intents are a bitmask controlling which events are delivered. `GatewayIntent` is defined in `src/core/events/types.py`; validation and event filtering live in `src/api/websocket/intents.py`.

| Bit | Value | Name | Events |
|---|---|---|---|
| 0 | `1 << 0` | `GUILDS` | Server create/update/delete, channels, roles |
| 1 | `1 << 1` | `GUILD_MEMBERS` | Member add/update/remove (privileged) |
| 2 | `1 << 2` | `GUILD_BANS` | Bans |
| 3 | `1 << 3` | `GUILD_EMOJIS` | Emoji updates |
| 4 | `1 << 4` | `GUILD_INTEGRATIONS` | Integrations |
| 5 | `1 << 5` | `GUILD_WEBHOOKS` | Webhook updates |
| 6 | `1 << 6` | `GUILD_INVITES` | Invites |
| 7 | `1 << 7` | `GUILD_VOICE_STATES` | Voice state updates |
| 8 | `1 << 8` | `GUILD_PRESENCES` | Presence updates (privileged) |
| 9 | `1 << 9` | `GUILD_MESSAGES` | Messages in servers |
| 10 | `1 << 10` | `GUILD_MESSAGE_REACTIONS` | Reactions |
| 11 | `1 << 11` | `GUILD_MESSAGE_TYPING` | Typing indicators |
| 12 | `1 << 12` | `DIRECT_MESSAGES` | Direct messages |
| 13 | `1 << 13` | `DIRECT_MESSAGE_REACTIONS` | DM reactions |
| 14 | `1 << 14` | `DIRECT_MESSAGE_TYPING` | DM typing |
| 15 | `1 << 15` | `MESSAGE_CONTENT` | Message content (privileged) |
| 16 | `1 << 16` | `SCHEDULED_EVENTS` | Scheduled events |
| 17 | `1 << 17` | `THREADS` | Threads |
| 18 | `1 << 18` | `AUTOMOD` | Auto-moderation events |
| 19 | `1 << 19` | `AUDIT_LOG` | Audit log entries |
| 20 | `1 << 20` | `ARTIFACTS` | Artifact fabric events |
| 21 | `1 << 21` | `SUMS` | PlexiSum workbook events |

- `DEFAULT_INTENTS` is `3178237` — the guild/message/DM/artifact/sum baseline, with no privileged bits.
- `ALL_INTENTS` is the OR of every defined bit. A negative, boolean, or unknown bit fails `validate_intents` and closes the socket with `4013` (`INVALID_INTENTS`).
- Privileged intents are `GUILD_MEMBERS` (`2`), `GUILD_PRESENCES` (`256`), and `MESSAGE_CONTENT` (`32768`). The gateway **rejects** an IDENTIFY carrying any of these bits with close code `4014` (`DISALLOWED_INTENTS`); no in-band approval flow exists on this path.

```javascript
const Intents = {
  GUILDS: 1 << 0,
  GUILD_MESSAGES: 1 << 9,
  ARTIFACTS: 1 << 20,
  SUMS: 1 << 21
};
const intents = Intents.GUILDS | Intents.GUILD_MESSAGES | Intents.ARTIFACTS | Intents.SUMS; // 3178237
```

For the full set, see [Gateway intents](../websocket/intents.md).

## Gateway opcodes

From `GatewayOpcode` (`src/api/websocket/opcodes.py`). "C→S" means client-to-server; "S→C" server-to-client.

| Op | Name | Direction |
|---|---|---|
| `0` | `DISPATCH` | S→C |
| `1` | `HEARTBEAT` | C→S |
| `2` | `IDENTIFY` | C→S |
| `3` | `PRESENCE_UPDATE` | C→S |
| `4` | `VOICE_STATE_UPDATE` | C→S |
| `6` | `RESUME` | C→S |
| `7` | `RECONNECT` | S→C |
| `8` | `REQUEST_GUILD_MEMBERS` | C→S |
| `9` | `INVALID_SESSION` | S→C |
| `10` | `HELLO` | S→C |
| `11` | `HEARTBEAT_ACK` | S→C |
| `12` | `SERVER_STATUS` | extension |
| `13` | `VERSION_CHECK` | extension |
| `20` | `VOICE_CONNECT` | voice signaling |
| `21` | `VOICE_DISCONNECT` | voice signaling |
| `22` | `VOICE_SDP_OFFER` | voice signaling |
| `23` | `VOICE_SDP_ANSWER` | voice signaling |
| `24` | `VOICE_ICE_CANDIDATE` | voice signaling |
| `25` | `VOICE_SPEAKING` | voice signaling |
| `26` | `VOICE_QUALITY` | voice signaling |
| `30` | `INTERACTION_CREATE` | interaction dispatch |
| `31` | `INTERACTION_RESPONSE` | interaction |
| `40` | `TYPING_START` | typing |
| `41` | `TYPING_STOP` | typing |
| `50` | `RATCHET_UPDATE` | channel ratchet |
| `60` | `ARTIFACT_SUBSCRIBE` | artifact fabric |
| `61` | `ARTIFACT_UNSUBSCRIBE` | artifact fabric |
| `62` | `ARTIFACT_OP` | artifact fabric |
| `63` | `ARTIFACT_SYNC` | artifact fabric |
| `64` | `SUM_SUBSCRIBE` | PlexiSum fabric |
| `65` | `SUM_UNSUBSCRIBE` | PlexiSum fabric |
| `66` | `SUM_OP` | PlexiSum fabric |
| `67` | `SUM_SYNC` | PlexiSum fabric |
| `68` | `ARTIFACT_OP_REJECTED` | artifact fabric |

See [Gateway opcodes](../websocket/opcodes.md).

## Interactions

### Command registration

**Not implemented.** There is no `POST /api/v1/applications/{id}/commands` route for registering, listing, or updating slash commands. The interaction-*handling* path below is implemented.

### Handle an interaction

Interactions arrive as `DISPATCH` (`op: 0`) with `t: "INTERACTION_CREATE"`; opcode `30` is also defined for interaction dispatch. Respond through:

```http
POST /api/v1/applications/interactions/{interaction_token}/callback
Content-Type: application/json
```

On success the server returns `204 No Content`. The body is `InteractionCallbackRequest` (`src/api/routes/applications.py`): `application_id` (snowflake string), `type` (response type), and optional `data`. The server verifies that `application_id` matches the token and rate-limits callbacks to **30 per 60 seconds per interaction token**.

```javascript
async function respond(interaction, data) {
  const res = await fetch(
    `/api/v1/applications/interactions/${interaction.token}/callback`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        application_id: interaction.application_id,
        type: 4,                      // channel message with source
        data
      })
    }
  );
  if (!res.ok) throw new Error(`callback failed: ${res.status}`);
}

// Inside ws.on('message', ...):
// if (payload.t === 'INTERACTION_CREATE' && payload.d.data?.name === 'ping') {
//   await respond(payload.d, { content: 'Pong!' });
// }
```

Response types (`InteractionResponseType`, `src/core/applications/models.py`): `1` pong, `4` channel message with source, `5` deferred channel message with source, `6` deferred update message, `7` update message, `8` autocomplete result, `9` modal.

Callback errors use the standard envelope: `400` `"Invalid request"`, `404` `"Resource not found"`, `409` `"Resource already exists"`, `410` `"Resource is archived"`, `429` `"Too many interaction callbacks"`, `500` internal error.

### Message components

Component types (`ComponentType`, `src/core/applications/models.py`): `1` action row, `2` button, `3` string select, `4` text input, `5` user select, `6` role select, `7` mentionable select, `8` channel select. Button styles (`ButtonStyle`): `1` primary, `2` secondary, `3` success, `4` danger, `5` link.

```javascript
await respond(interaction, {
  content: 'Choose an option:',
  components: [{
    type: 1,
    components: [
      { type: 2, label: 'Option A', style: 1, custom_id: 'option_a' },
      { type: 2, label: 'Option B', style: 2, custom_id: 'option_b' }
    ]
  }]
});
```

Callback data is bounded (`src/api/routes/applications.py`): `content` ≤ 2000 characters, `embeds` and `attachments` ≤ 10 each, `choices` ≤ 25, complex JSON fields ≤ 8192 characters, and the serialized `data` ≤ 64 KiB.

## Rate limits

Defaults from `src/config_defaults.py` (`rate_limiting`). They are configurable — do not hard-code them.

| Scope | Requests | Window | Burst | Hourly | Daily |
|---|---|---|---|---|---|
| Global | 25,000 | 60 s | 5,000 | — | — |
| User | 10,000 | 60 s | 2,500 | 300,000 | 5,000,000 |
| IP | 5,000 | 60 s | 1,500 | 150,000 | 1,000,000 |

- Bot requests use `bot_multiplier` = `1.5` (their buckets refill more slowly).
- Gateway: `websocket.rate_limit_per_minute` = 120 payloads/minute; `websocket.max_connections_per_user` = 5 — a sixth concurrent IDENTIFY is closed with `4008` (`RATE_LIMITED`). There is no "one IDENTIFY per five seconds" rule in this server.
- Interaction callbacks: 30 per 60 seconds per token.
- On `429`, honor `Retry-After` and back off; check `X-RateLimit-Remaining` / `X-RateLimit-Reset` where present. See [Rate limits](../rate-limits.md).

## Install and manage bots on servers

All routes are under `/api/v1`. Management endpoints require a **user** token; a bot cannot approve itself.

Admin actions:

| Action | Request |
|---|---|
| Approve a bot | `POST /bots/servers/{server_id}/approve` with `{"application_id":"...","permissions":"0","bot_name":"..."}` → `201` |
| List approved bots | `GET /bots/servers/{server_id}/approved` |
| Remove an approved bot | `DELETE /bots/servers/{server_id}/approved/{application_id}` |
| List requests | `GET /bots/servers/{server_id}/requests?status_filter=pending` |
| Review a request | `PUT /bots/servers/{server_id}/requests/{request_id}` with `{"approve":true,"review_reason":"..."}` |

User actions:

| Action | Request |
|---|---|
| Request a bot | `POST /bots/servers/{server_id}/request` with `{"application_id":"...","reason":"..."}` |
| Browse the directory | `GET /bots/directory?limit=50&offset=0` (optional `server_id` filters out bots already installed) |
| Get a profile | `GET /bots/profiles/{application_id}` |
| Update a profile | `PUT /bots/profiles/{application_id}` with `short_description`, `website_url`, `support_url`, `tags`, `nsfw`, `private` |
| List authorized apps | `GET /bots/authorized-apps` |
| Revoke an app | `DELETE /bots/authorized-apps/{token_id}` |

Bot owners can also `POST /bots/{bot_id}/disable` and `POST /bots/{bot_id}/enable`. Server admins can review bots under `/admin` (the admin bots router is mounted at the configured admin path).

Limits come from `src/config_defaults.py` (`bots`): `max_per_server` = 10, `max_per_server_premium` = 50; `allow_custom_bots` = `false` and `allow_custom_bots_premium` = `true`. The approve handler returns `400` `"Bot limit reached"` or `402` `"Feature requires valid license"` when a limit or license gate applies.

## OAuth 2.0

Plexichat is **not** an OAuth 2.0 authorization server today: there is no `/oauth2/authorize` endpoint, so the classic `scope=bot&permissions=...` invite URL cannot be used. The live OAuth routes are inbound **login** flows for users:

```http
GET  /api/v1/auth/oauth/{provider}/login?redirect_uri=...&code_challenge=...&code_challenge_method=S256
POST /api/v1/auth/oauth/{provider}/callback
```

They use PKCE with `S256` and an exact `redirect_uri` allow-list. The server sets an `HttpOnly` cookie named `plexichat_oauth_state` and rejects a mismatched `state` (`src/api/routes/auth/oauth.py`). See the [Authentication API](../api/authentication.md) and [OAuth integration](../client-development/oauth-integration.md).

## Reliability checklist

- Reconnect with exponential backoff; use `RESUME` (`op: 6`) with your session id and last sequence where supported, otherwise re-identify.
- Never log tokens. Keep them in environment variables and rotate them by recreating the bot credential.
- Treat snowflake IDs as opaque strings.
- Handle the `{"error":{"code":...,"message":...}}` envelope and retry `429` responses using `Retry-After`.

## Related documentation

- [API reference](../api/index.md)
- [WebSocket connection guide](../websocket/connection.md)
- [Gateway events](../websocket/events.md)
- [Gateway opcodes](../websocket/opcodes.md)
- [OAuth scopes](../oauth-scopes.md) — derived from `PERMISSION_SCOPES` (`src/core/admin/permissions.py`)
- [Rate limits](../rate-limits.md) — defaults from `src/config_defaults.py`
- [Error codes](../errors.md) — envelope `{"error":{"code":...,"message":...}}`
- [Webhooks API](../api/webhooks.md)
