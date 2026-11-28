# Bot development

Build automated accounts that talk to Plexichat through the HTTP API and the WebSocket gateway. This guide covers the full lifecycle: creating an application and its bot, authenticating as the bot, receiving events, responding to interactions, installing the bot on servers, and operating it in production.

Every statement here is grounded in the committed source. The relevant reference points are `src/api/routes/applications.py`, `src/api/routes/bots.py`, `src/api/websocket/gateway.py`, `src/api/websocket/opcodes.py`, `src/core/events/types.py`, `src/core/applications/models.py`, `src/api/schemas/common.py`, and `src/config_defaults.py`.

## Before you start

- The REST prefix defaults to `/api/v1` (`api_prefix` in `src/config_defaults.py`). All HTTP paths below are relative to that prefix unless stated otherwise.
- The WebSocket gateway is mounted at `/gateway` by `gateway_endpoint` (`src/api/websocket/gateway.py`), not at `/ws`. Development clients connect to `ws://localhost:8000/gateway`; production clients use `wss://your-host/gateway`.
- IDs are snowflakes serialized as decimal **strings** (the `SnowflakeID` type in `src/api/schemas/common.py`). Do not parse them into 64-bit floating point numbers.
- Errors use a single envelope, `ErrorResponse`/`ErrorDetail` in `src/api/schemas/common.py`:

  ```json
  { "error": { "code": 400, "message": "Human-readable description" } }
  ```

- For the complete HTTP surface, see the [API reference](../api/index.md); for transport details, see the [WebSocket guide](../client-development/websocket.md).

## Create a bot

A bot is owned by an **application**. Creating the application does not create a bot account; that is a separate step.

### 1. Create the application

```http
POST /api/v1/applications
Authorization: Bearer YOUR_USER_TOKEN
Content-Type: application/json

{
  "name": "My Awesome Bot",
  "description": "A bot that does awesome things",
  "redirect_uris": ["https://mybot.example.com/callback"],
  "allowed_scopes": ["identify"],
  "bot_public": true,
  "bot_require_code_grant": false
}
```

`CreateApplicationRequest` (`src/api/routes/applications.py`) accepts `name`, `description`, `icon_emoji`, `redirect_uris`, `allowed_scopes`, `bot_public`, and `bot_require_code_grant`. `redirect_uris` is the OAuth callback allow-list and is validated at the write boundary; it is a request-only field and is **not** echoed back in the response. The create route returns `201 Created` with an `ApplicationResponse`:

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
  "allowed_scopes": ["identify"],
  "created_at": 1704067200
}
```

`bot_id` is `null` and `bot` is `false` until the next step. A client secret is not returned on create; manage it with `POST /api/v1/applications/{application_id}/regenerate-secret`, which returns `{"secret": "..."}`.

### 2. Create the bot account and token

```http
POST /api/v1/applications/{application_id}/bot
Authorization: Bearer YOUR_USER_TOKEN
```

The route returns `201 Created` with `BotTokenResponse` (`token` and `bot_id`):

```json
{
  "token": "bot_token_here",
  "bot_id": "987654321098765432"
}
```

After this call the application's `bot_id` is set and `bot` is `true`. Creating a second bot for the same application is rejected with `409` (`"Bot username already taken"`); quota failures return `429` (`"Bot limit exceeded"`). Store the token securely — it grants full access to the bot account.

## Authenticate as a bot

User sessions send `Authorization: Bearer <token>`; bots send `Authorization: Bot <token>` (both forms are accepted by the authentication middleware, `src/api/middleware/authentication.py`). The `Bot` prefix is also used inside the gateway `IDENTIFY` payload.

The gateway validates `token`, `intents`, and `properties` on `IDENTIFY` (`src/api/websocket/handlers/connection.py`). Privileged intents are rejected unless approved for the server.

## Choose a delivery method

### WebSocket gateway (real-time)

Use the gateway when you need low latency, the full event stream, or the ability to initiate messages at any time.

- **Pros:** real-time dispatch of subscribed events, low latency, bidirectional.
- **Cons:** a persistent connection and connection-state management are required.

```javascript
const INTENTS = 3178237; // GUILDS | GUILD_MESSAGES | ARTIFACTS | SUMS + baseline (see Intents)

const ws = new WebSocket('ws://localhost:8000/gateway');
ws.addEventListener('open', () => {
  ws.send(JSON.stringify({
    op: 2, // IDENTIFY
    d: {
      token: 'Bot bot_token_here',
      properties: { os: 'linux', browser: 'my-bot', device: 'server' },
      intents: INTENTS
    }
  }));
});
ws.addEventListener('message', (event) => {
  const payload = JSON.parse(event.data);
  // DISPATCH frames are op 0 with a `t` event name and `d` data.
  if (payload.op === 0 && payload.t === 'MESSAGE_CREATE') {
    console.log(payload.d.content);
  }
});
```

### Inbound webhooks (serverless)

Inbound channel/server webhooks — posting messages *into* Plexichat — are implemented; see the [Webhooks API](../api/webhooks.md). Outbound application webhooks (Plexichat calling *your* URL) are **not implemented**: there is no route to create or manage them. Database tables exist, but no HTTP API exposes them. Treat outbound webhooks as roadmap, not a supported delivery method.

## Configure intents

Intents filter which event classes the gateway dispatches to you. They are defined by `GatewayIntent` in `src/core/events/types.py` and calculated as a bitwise OR.

| Bit | Value | Name | Description |
|---|---|---|---|
| 0 | `1 << 0` | `GUILDS` | Server create/update/delete |
| 1 | `1 << 1` | `GUILD_MEMBERS` | Member add/update/remove (privileged) |
| 2 | `1 << 2` | `GUILD_BANS` | Bans |
| 3 | `1 << 3` | `GUILD_EMOJIS` | Emoji updates |
| 4 | `1 << 4` | `GUILD_INTEGRATIONS` | Integrations |
| 5 | `1 << 5` | `GUILD_WEBHOOKS` | Webhook updates |
| 6 | `1 << 6` | `GUILD_INVITES` | Invites |
| 7 | `1 << 7` | `GUILD_VOICE_STATES` | Voice state updates |
| 8 | `1 << 8` | `GUILD_PRESENCES` | Presence updates (privileged) |
| 9 | `1 << 9` | `GUILD_MESSAGES` | Server messages |
| 10 | `1 << 10` | `GUILD_MESSAGE_REACTIONS` | Reactions |
| 11 | `1 << 11` | `GUILD_MESSAGE_TYPING` | Typing indicators |
| 12 | `1 << 12` | `DIRECT_MESSAGES` | Direct messages |
| 13 | `1 << 13` | `DIRECT_MESSAGE_REACTIONS` | DM reactions |
| 14 | `1 << 14` | `DIRECT_MESSAGE_TYPING` | DM typing |
| 15 | `1 << 15` | `MESSAGE_CONTENT` | Message content (privileged) |
| 16 | `1 << 16` | `SCHEDULED_EVENTS` | Scheduled events |
| 17 | `1 << 17` | `THREADS` | Threads |
| 18 | `1 << 18` | `AUTOMOD` | Auto-moderation |
| 19 | `1 << 19` | `AUDIT_LOG` | Audit log entries |
| 20 | `1 << 20` | `ARTIFACTS` | Artifact fabric events |
| 21 | `1 << 21` | `SUMS` | PlexiSum workbook events |

- **Privileged intents** (`GatewayIntent.privileged_intents()`) are `GUILD_MEMBERS`, `GUILD_PRESENCES`, and `MESSAGE_CONTENT`. `IDENTIFY` with one of these and no server-side approval is rejected.
- **Default intents** (`GatewayIntent.default_intents()`) are all non-privileged guild/message/direct-message intents plus `ARTIFACTS` and `SUMS`; the resulting bitmask is `3178237`. Omitting `intents` from `IDENTIFY` falls back to this default.
- `ARTIFACTS` is required for artifact fabric frames and `SUMS` for PlexiSum frames; both are in the default set.

```javascript
const Intents = {
  GUILDS: 1 << 0,
  GUILD_MEMBERS: 1 << 1,
  GUILD_MESSAGES: 1 << 9,
  MESSAGE_CONTENT: 1 << 15,
  ARTIFACTS: 1 << 20,
  SUMS: 1 << 21
};
const intents = Intents.GUILDS | Intents.GUILD_MESSAGES | Intents.ARTIFACTS | Intents.SUMS;
// A full list of gateway opcodes is in the gateway documentation.
```

## Gateway opcodes

`GatewayOpcode` lives in `src/api/websocket/opcodes.py`. Opcodes marked client→server may be sent by your bot; the rest are server-push only.

| Opcode | Name | Direction |
|---|---|---|
| `0` | `DISPATCH` | Server → client |
| `1` | `HEARTBEAT` | Client → server |
| `2` | `IDENTIFY` | Client → server |
| `3` | `PRESENCE_UPDATE` | Client → server |
| `4` | `VOICE_STATE_UPDATE` | Client → server |
| `6` | `RESUME` | Client → server |
| `7` | `RECONNECT` | Server → client |
| `8` | `REQUEST_GUILD_MEMBERS` | Client → server |
| `9` | `INVALID_SESSION` | Server → client |
| `10` | `HELLO` | Server → client |
| `11` | `HEARTBEAT_ACK` | Server → client |
| `12` | `SERVER_STATUS` | Extension |
| `13` | `VERSION_CHECK` | Extension |
| `20`–`26` | `VOICE_CONNECT`, `VOICE_DISCONNECT`, `VOICE_SDP_OFFER`, `VOICE_SDP_ANSWER`, `VOICE_ICE_CANDIDATE`, `VOICE_SPEAKING`, `VOICE_QUALITY` | Voice signaling |
| `30` | `INTERACTION_CREATE` | Dispatch for interactions |
| `31` | `INTERACTION_RESPONSE` | Interaction transport |
| `40`, `41` | `TYPING_START`, `TYPING_STOP` | Typing |
| `50` | `RATCHET_UPDATE` | Channel ratchet |
| `60`–`63` | `ARTIFACT_SUBSCRIBE`, `ARTIFACT_UNSUBSCRIBE`, `ARTIFACT_OP`, `ARTIFACT_SYNC` | Artifact fabric |
| `64`–`67` | `SUM_SUBSCRIBE`, `SUM_UNSUBSCRIBE`, `SUM_OP`, `SUM_SYNC` | PlexiSum fabric |
| `68` | `ARTIFACT_OP_REJECTED` | Artifact fabric (server → client) |

See also [Gateway opcodes](../websocket/opcodes.md) and [close codes](../websocket/close-codes.md).

## Interactions and commands

### Command registration is not implemented

There is no route to create, list, or update application commands (`src/api/routes/applications.py` exposes no `/commands` endpoint). You cannot register a slash command through the API today. The interaction *delivery and response* path below is implemented, so bots of an existing application can still receive and answer interactions.

### Handle and answer an interaction

Interactions arrive as gateway dispatches with `op: 30` (`INTERACTION_CREATE`). Answer by calling the callback endpoint:

```javascript
const API = 'https://your-host/api/v1';

ws.addEventListener('message', async (event) => {
  const payload = JSON.parse(event.data);
  if (payload.op !== 30 || payload.t !== 'INTERACTION_CREATE') return;
  const interaction = payload.d;
  if (interaction.data?.name === 'ping') {
    await respond(interaction.token, {
      application_id: interaction.application_id,
      type: 4,                       // CHANNEL_MESSAGE_WITH_SOURCE
      data: { content: 'Pong!' }
    });
  }
});

async function respond(token, body) {
  const res = await fetch(`${API}/applications/interactions/${encodeURIComponent(token)}/callback`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  if (!res.ok) console.error('callback failed', res.status, await res.text());
  return res; // 204 No Content on success
}
```

This is `POST /api/v1/applications/interactions/{interaction_token}/callback` in `src/api/routes/applications.py`. The body is `InteractionCallbackRequest`: `application_id`, `type`, and optional `data`. `application_id` is verified against the token, and the endpoint is rate limited to 30 callbacks per 60 seconds per interaction token.

Response types come from `InteractionResponseType` in `src/core/applications/models.py`:

| Value | Name |
|---|---|
| `1` | `PONG` |
| `4` | `CHANNEL_MESSAGE_WITH_SOURCE` |
| `5` | `DEFERRED_CHANNEL_MESSAGE_WITH_SOURCE` |
| `6` | `DEFERRED_UPDATE_MESSAGE` |
| `7` | `UPDATE_MESSAGE` |
| `8` | `APPLICATION_COMMAND_AUTOCOMPLETE_RESULT` |
| `9` | `MODAL` |

Error responses use the standard envelope: `400` invalid payload, `404` unknown token, `409` already responded, `410` expired interaction, `429` rate limited (with `Retry-After`), `500` internal error. Content is bounded (`MAX_CALLBACK_CONTENT_LENGTH = 2000`, `MAX_CALLBACK_COMPLEX_JSON_LENGTH = 8192`, `MAX_CALLBACK_EMBEDS = 10`).

## Message components

Components are interactive elements attached to a callback's `data.components`. Component types are defined by `ComponentType` in `src/core/applications/models.py` (`1` action row, `2` button, `3` string select, and additional select/input types).

### Buttons

```javascript
await respond(token, {
  application_id: interaction.application_id,
  type: 4,
  data: {
    content: 'Choose an option:',
    components: [{
      type: 1, // action row
      components: [
        { type: 2, label: 'Option A', style: 1, custom_id: 'option_a' },
        { type: 2, label: 'Option B', style: 2, custom_id: 'option_b' }
      ]
    }]
  }
});
```

`ButtonStyle` (`PRIMARY=1`, `SECONDARY=2`, `SUCCESS=3`, `DANGER=4`, `LINK=5`) is defined in the same module.

### Select menus

```javascript
await respond(token, {
  application_id: interaction.application_id,
  type: 4,
  data: {
    content: 'Select a role:',
    components: [{
      type: 1,
      components: [{
        type: 3, // string select
        custom_id: 'role_select',
        options: [
          { label: 'Moderator', value: 'mod_role_id', description: 'Can moderate messages' },
          { label: 'Member', value: 'member_role_id', description: 'Regular member' }
        ]
      }]
    }]
  }
});
```

## Handle rate limits

Defaults are defined in `rate_limiting` in `src/config_defaults.py`; enforcement reads runtime config and the fallbacks in `src/core/ratelimit/config.py` mirror these values. Override them in `config.yaml` (and in any reverse proxy) rather than hard-coding them in your bot.

| Scope | Requests | Window (s) | Burst | Hourly | Daily |
|---|---|---|---|---|---|
| Global | 25,000 | 60 | 5,000 | — | — |
| User | 10,000 | 60 | 2,500 | 300,000 | 5,000,000 |
| IP | 5,000 | 60 | 1,500 | 150,000 | 1,000,000 |

Bot requests are multiplied by `bot_multiplier = 1.5`. There is also a dedicated bots configuration block (`bots.rate_limits`: 30 requests/minute, burst 10) for bot-management endpoints.

Inspect `X-RateLimit-Remaining` and `X-RateLimit-Reset`. On `429`, honour `Retry-After` before retrying. See [Rate limits](../rate-limits.md) for the full policy and [Error codes](../errors.md) for the envelope.

```javascript
async function requestWithRetry(url, options) {
  for (;;) {
    const res = await fetch(url, options);
    if (res.status !== 429) return res;
    const retryAfter = Number(res.headers.get('Retry-After')) || 5;
    await new Promise((resolve) => setTimeout(resolve, retryAfter * 1000));
  }
}
```

## Install and manage bots on servers

A bot must be approved by a server administrator before it is installed. The flow is request → review → approved installation. These routes are mounted with the `/bots` prefix (`src/api/routes/bots.py`). Mutations require a **user** token: bot credentials cannot be used to approve, request, revoke, or edit owner-scoped bot state.

**Approve a bot (admin)**

```http
POST /api/v1/bots/servers/{server_id}/approve
Authorization: Bearer YOUR_USER_TOKEN
Content-Type: application/json

{ "application_id": "123456789012345678", "permissions": "0", "bot_name": "My Utility Bot" }
```

Returns `201` with an `ApprovedBotResponse`. Duplicates and limit breaches are reported with the envelope (`409`/`429` class errors from `BotAlreadyApprovedError` / `BotLimitError`).

**List approved bots**

```http
GET /api/v1/bots/servers/{server_id}/approved
Authorization: Bearer YOUR_USER_TOKEN
```

**Remove an approved bot**

```http
DELETE /api/v1/bots/servers/{server_id}/approved/{application_id}
Authorization: Bearer YOUR_USER_TOKEN
```

Returns `204 No Content`.

**Request a bot (user)**

```http
POST /api/v1/bots/servers/{server_id}/request
Authorization: Bearer YOUR_USER_TOKEN
Content-Type: application/json

{ "application_id": "123456789012345678", "reason": "This bot would help with moderation" }
```

Returns `201` with a `BotRequestResponse` (`id`, `server_id`, `application_id`, `requester_id`, `reason`, `status`, `reviewed_by`, `review_reason`, `created_at`).

**Review a request (admin)**

```http
PUT /api/v1/bots/servers/{server_id}/requests/{request_id}
Authorization: Bearer YOUR_USER_TOKEN
Content-Type: application/json

{ "approve": true, "review_reason": "Approved, looks useful" }
```

**List requests**

```http
GET /api/v1/bots/servers/{server_id}/requests?status_filter=pending
Authorization: Bearer YOUR_USER_TOKEN
```

**Browse the directory**

```http
GET /api/v1/bots/directory?limit=50&offset=0
GET /api/v1/bots/directory?server_id={server_id}&limit=50&offset=0
```

Pass `server_id` to filter out bots already installed on that server. Entries are `BotDirectoryEntry` objects with scrubbed, developer-supplied text.

**Bot profiles**

```http
GET /api/v1/bots/profiles/{application_id}
PUT /api/v1/bots/profiles/{application_id}
Authorization: Bearer YOUR_USER_TOKEN
Content-Type: application/json

{
  "short_description": "A moderation bot with auto-flagging",
  "website_url": "https://mybot.example.com",
  "support_url": "https://example.com/support",
  "tags": ["moderation", "automod", "security"],
  "nsfw": false,
  "private": false
}
```

`BotProfileResponse` also exposes `description`, `avatar_url`, `banner_url`, and `github_url`.

**Authorized OAuth applications**

```http
GET /api/v1/bots/authorized-apps
Authorization: Bearer YOUR_USER_TOKEN

DELETE /api/v1/bots/authorized-apps/{token_id}
Authorization: Bearer YOUR_USER_TOKEN
```

The list returns `AuthorizedAppResponse` entries (`last_used_at` is `null` until first use).

**Admin UI.** Server administrators can also manage bots under `/admin` → **Bots**, which shows totals for bots, approved installations, and pending requests.

### Licensing limits

The `bots` block in `src/config_defaults.py` defines the defaults:

| Setting | Default | Premium |
|---|---|---|
| `max_per_server` | 10 | 50 |
| `allow_custom_bots` | `False` | `True` |
| `curated_bots_only` | `False` | — |

## OAuth 2.0

Plexichat is **not** an OAuth 2.0 authorization server today. There is no `/oauth2/authorize` endpoint, so the classic `scope=bot&permissions=...` invitation URL does not work. The only live OAuth routes are *inbound* provider sign-in flows for user login (`src/api/routes/auth/oauth.py`):

```http
GET /api/v1/auth/oauth/{provider}/login?redirect_uri=...&code_challenge=...&code_challenge_method=S256
POST /api/v1/auth/oauth/{provider}/callback
```

At initiation, supply a `code_challenge` (43–128 characters from `A-Za-z0-9-._~`) with `code_challenge_method=S256`, and supply the `code_verifier` at the callback. The server binds the flow with an `HttpOnly` cookie named `plexichat_oauth_state` and rejects a mismatched `state`; redirect URIs must be on the configured allow-list. See [OAuth integration](../client-development/oauth-integration.md), [OAuth scopes](../oauth-scopes.md), and the [Authentication API](../api/authentication.md#sign-in-with-oauth).

## Test a bot

Run the server locally and point your client at it:

```bash
cd plexichat
python main.py
```

```javascript
// bot.js — a minimal ping bot using only the platform protocol
const API = 'http://localhost:8000/api/v1';
const token = process.env.BOT_TOKEN;
const ws = new WebSocket('ws://localhost:8000/gateway');

ws.addEventListener('open', () => ws.send(JSON.stringify({
  op: 2,
  d: { token: `Bot ${token}`, intents: 3178237,
       properties: { os: 'linux', browser: 'ping-bot', device: 'server' } }
})));

ws.addEventListener('message', async (event) => {
  const p = JSON.parse(event.data);
  if (p.op === 0 && p.t === 'MESSAGE_CREATE' && p.d.content === '!ping') {
    await fetch(`${API}/channels/${p.d.channel_id}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bot ${token}` },
      body: JSON.stringify({ content: 'Pong!' })
    });
  }
});
```

`POST /api/v1/channels/{channel_id}/messages` accepts a body containing `content`, `attachments`, `embeds`, or `poll` (`src/api/routes/messages/README.md`). Unit-test your command handlers independently of the transport, and use an integration test server for gateway and REST behavior.

## Deploy and operate

- **Process supervision:** run the bot as a managed service (`systemd`, PM2, or a container) so it restarts after a crash. Keep the token in an environment variable, never in source control.
- **Reconnection:** watch for gateway close frames and reconnect, re-issuing `IDENTIFY` (or `RESUME` when you have a valid session). Use bounded exponential backoff.
- **Health:** expose a `/health` endpoint in your own service and monitor gateway disconnects, `429` counts, and interaction callback failures.
- **Security:** validate all user input, use HTTPS for any externally reachable endpoint, and rotate tokens periodically.

## Related documentation

- [API reference](../api/index.md)
- [WebSocket guide](../client-development/websocket.md)
- [Gateway opcodes](../websocket/opcodes.md)
- [Webhooks API](../api/webhooks.md)
- [OAuth integration](../client-development/oauth-integration.md)
- [OAuth scopes](../oauth-scopes.md)
- [Rate limits](../rate-limits.md)
- [Error codes](../errors.md)
