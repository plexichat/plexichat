# Build a custom client

Plexichat exposes two integration surfaces: a JSON REST API under `/api/v1` and a WebSocket gateway at `/gateway`. This guide covers authentication, calling the API, consuming gateway events, caching state, and the data types and limits you will meet along the way. For the wider map of client docs, start at the [client development index](index.md).

## Before you start

- Create an account and make your first requests with the [getting started guide](../getting-started.md).
- Keep the [API reference](../api/index.md) and [authentication API](../api/authentication.md) open for full schemas.
- Use the [data types](../data-types.md), [errors](../errors.md), and [rate limits](../rate-limits.md) pages for cross-cutting details.

Authoritative source for the behavior below: `src/config_defaults.py` (API prefix, limits, runtime config), `src/api/routes/auth/` (authentication), `src/api/websocket/gateway.py` and `src/api/websocket/opcodes.py` (gateway), `src/core/events/types.py` (events and intents), and `src/api/schemas/` (wire shapes).

### Endpoint addresses

| Environment | REST base | Gateway |
| --- | --- | --- |
| Local server | `http://localhost:8000/api/v1` | `ws://localhost:8000/gateway` |
| Your deployment | `https://<host>/api/v1` | `wss://<host>/gateway` |

The REST prefix is `api.api_prefix` and defaults to `/api/v1` (`src/config_defaults.py`). Every REST path in this guide includes it. The gateway is mounted at `/gateway` directly — **not** under `/api/v1` — by `@router.websocket("/gateway")` in `src/api/websocket/gateway.py`. A server started with `python main.py` listens on port 8000 by default.

The bundled web client reads its API origin at runtime from `window.PLEXICHAT_CONFIG.serverUrl`, injected at `/config.js` (`docker/runtime/client-config.js`, `src/config_defaults.py`). Build URLs from that value rather than hard-coding a host; see [Static client serving](../features/static-client.md).

## Authentication

### Sessions are cookies by default

Login, registration, refresh, 2FA completion, OAuth callbacks, and passkey login set an HttpOnly session cookie named `__Host-plexichat_token` when `Secure` is on (the default), or the legacy `plexichat_token` when `authentication.security.session_cookie_secure: false` relaxes it for plain-HTTP local development. The cookie is `Path=/`, `SameSite=Lax`; both names are accepted on input, so clients never need to parse it (it is HttpOnly anyway). The JSON body carries a status marker and `expires_in` (the session lifetime in seconds) but **no** raw token unless the caller explicitly opts in:

```http
X-Plexichat-Token-Mode: bearer
```

With that header the raw bearer token is echoed in the response's `token` field (`src/api/routes/auth/cookies.py`, `src/api/schemas/auth.py`). Browsers should use the cookie flow; CLI, bot, and self-test clients that cannot persist cookies should opt in and send `Authorization: Bearer <token>` on later requests.

Cookie-authenticated mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) require the CSRF marker header `X-Plexichat-Request: 1` (`src/api/middleware/authentication.py`). Cross-origin cookie clients must also be allowed by the server's CORS configuration.

All auth routes are mounted under `/api/v1/auth` (`src/api/routes/auth/router.py`).

### Register

```http
POST /api/v1/auth/register
Content-Type: application/json

{
  "username": "johndoe",
  "email": "john@example.com",
  "password": "SecurePass123!"
}
```

`RegisterRequest` requires `username` (3–32 characters), `email`, and `password`; `age`, `age_verified`, and `dob` are optional and are validated when the age gate is enabled (`src/api/schemas/auth.py`, `src/api/routes/auth/register.py`). Registration creates a session automatically, so the response is the same `LoginResponse` as a successful login:

```json
{
  "status": "success",
  "token": null,
  "user": {
    "id": "123456789012345678",
    "username": "johndoe",
    "email": "john@example.com"
  },
  "expires_in": 604800
}
```

`token` is `null` in the cookie flow; the credential is in the `Set-Cookie` header. `409` means the username or email already exists, `400` means invalid registration data.

### Log in

```http
POST /api/v1/auth/login
Content-Type: application/json

{
  "username": "johndoe",
  "password": "SecurePass123!"
}
```

The identifier field is `username` and accepts **either a username or an email address** (up to 254 characters); `LoginRequest` has no `email` field. An optional `device_fingerprint` (8–256 characters) lets a previously trusted device skip the 2FA challenge. Invalid credentials, locked, disabled, and unverified accounts all return `401` with the same message, so do not use the response to probe account state (`src/api/routes/auth/login.py`).

On success you get `status: "success"`, `user`, `expires_in`, and the HttpOnly cookie (plus `token` only with the bearer opt-in header).

### Complete a two-factor challenge

When 2FA is enabled, login still returns `200 OK` but with a challenge instead of a session:

```json
{
  "status": "two_factor_required",
  "token": null,
  "user": null,
  "challenge_token": "challenge_token_here",
  "methods": ["totp", "backup_code"],
  "expires_in": 300
}
```

Here `expires_in` is the challenge TTL, not a session lifetime. Submit the code with the challenge token:

```http
POST /api/v1/auth/2fa
Content-Type: application/json

{
  "challenge_token": "challenge_token_here",
  "code": "123456"
}
```

The `code` is 6–8 characters (TOTP or backup code). Success returns a standard `LoginResponse` and sets the session cookie; `401` covers invalid/expired codes and challenges, `429` covers too many attempts (`src/api/routes/auth/two_factor.py`). See also [Two-factor authentication](../end-user/two-factor-authentication.md).

### Sign in with an identity provider (OAuth, PKCE S256)

Plexichat is an **inbound** OAuth 2.0 client: it lets users sign in with Google, GitHub, Microsoft, or GitLab. It is not an OAuth 2.0 authorization server and does not issue tokens to third-party apps (`src/api/routes/auth/oauth.py`, `src/api/routes/auth/oauth_config.py`, [OAuth integration](oauth-integration.md)).

**Step 1 — initiate login:**

```http
GET /api/v1/auth/oauth/google/login?redirect_uri=https://app.example.com/callback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

| Parameter | Required | Rules |
| --- | --- | --- |
| `provider` | Yes | `google`, `github`, `microsoft`, or `gitlab` |
| `redirect_uri` | Yes | Must equal an entry in `oauth.<provider>.allowed_redirect_uris` exactly. No prefix, substring, glob, case folding, or trailing-slash normalization. |
| `code_challenge` | Yes when PKCE is enabled | 43–128 unreserved characters (`A-Z a-z 0-9 - . _ ~`). The browser generates it; the server never mints a verifier. |
| `code_challenge_method` | No | `S256` only if supplied; `plain` is rejected with `400`. |
| `code_verifier` | No | Must **not** be sent here; keep it secret until the callback. |

Response `200 OK`:

```json
{
  "url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=...&state=...",
  "auth_url": "https://accounts.google.com/o/oauth2/v2/auth?client_id=...&state=...",
  "state": "random_state_string"
}
```

The server also sets a short-lived `HttpOnly`, `Secure`, `SameSite=Lax` cookie named `plexichat_oauth_state` scoped to `Path=/api/v1/auth/oauth` (TTL 600 seconds by default). Return the same `state` in the callback; the cookie must match it.

**Step 2 — complete the callback:**

```http
POST /api/v1/auth/oauth/google/callback
Content-Type: application/json

{
  "code": "authorization_code_from_provider",
  "state": "random_state_string",
  "redirect_uri": "https://app.example.com/callback",
  "code_verifier": "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
}
```

The state is single-use, the redirect URI is checked against the allow-list again, and `verify_pkce` checks the S256 verifier. Success returns a standard `LoginResponse` and sets the session cookie. Errors use the standard envelope: `400` for allow-list, state, cookie, or PKCE failures, `404` for an unknown provider, `401` for token-exchange failures. OAuth scopes for an app that you build on top of Plexichat are described in [OAuth scopes](../oauth-scopes.md).

### Use the session and mint a gateway ticket

For non-cookie clients, send the bearer on every authenticated REST request:

```http
Authorization: Bearer session_token_here
```

The WebSocket gateway must never see the long-lived session token. Mint a short-lived, single-use ticket instead:

```http
POST /api/v1/auth/ws-ticket
Authorization: Bearer session_token_here
```

```json
{
  "ticket": "wst.example_ticket_value",
  "expires_in": 60
}
```

The `wst.*` ticket is consumed on first use and expires after 60 seconds (`src/api/routes/auth/sessions.py`, `src/core/auth/managers/session/tickets.py`). Mint a fresh ticket for every (re)connect and pass it as the gateway `IDENTIFY` token.

## Call the REST API

### A small client

```javascript
class PlexiAPI {
  constructor({ baseUrl, token = null, cookieMode = true }) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.token = token;               // set only for non-browser clients
    this.cookieMode = cookieMode;
  }

  async request(method, path, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.cookieMode) {
      headers['X-Plexichat-Request'] = '1';   // CSRF marker for cookie auth
    } else if (this.token) {
      headers['Authorization'] = `Bearer ${this.token}`;
    }

    const response = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      credentials: this.cookieMode ? 'include' : 'omit',
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      const error = new Error(payload.error?.message || `HTTP ${response.status}`);
      error.status = response.status;
      error.code = payload.error?.code;                       // ErrorResponse
      error.retryAfter = Number(response.headers.get('Retry-After')) || 0;
      throw error;
    }
    return response.json();
  }

  getUser()                       { return this.request('GET', '/users/@me'); }
  getServers()                    { return this.request('GET', '/servers'); }
  getMessages(channelId, limit = 50) {
    return this.request('GET', `/channels/${channelId}/messages?limit=${limit}`);
  }
  sendMessage(channelId, content) {
    return this.request('POST', `/channels/${channelId}/messages`, { content });
  }
}
```

`GET /channels/{channel_id}/messages` takes a `limit` of 1–100 (default 50) and cursor pagination with `before` and `after` (`src/api/routes/messages/README.md`). Snowflake IDs in paths and JSON are strings.

### Handle errors

Every error body uses `ErrorResponse` from `src/api/schemas/common.py`:

```json
{ "error": { "code": 401, "message": "Invalid or expired token" } }
```

| Status | What to do |
| --- | --- |
| `400` | Fix the request — validation, redirect URI allow-list, or PKCE format. |
| `401` | Re-authenticate; the token is invalid or expired. |
| `403` | Show a permission error. |
| `404` | Show a not-found state. For `GET /users/{id}/presence`, `404` also means you are not the user, a friend, or a shared-server member; it does not mean `offline` (`src/api/routes/presence.py`). |
| `409` | Conflict — for example a duplicate registration or a stale message edit. |
| `429` | Retry after the `Retry-After` delay. |
| `500` | Show a generic error and log the details. |

## Connect to the WebSocket gateway

The lifecycle is implemented in `src/api/websocket/gateway.py`: the server accepts the socket, sends `HELLO`, and then processes `IDENTIFY`, `RESUME`, and heartbeats. The server validates the handshake `Origin` before the ASGI upgrade, so serve your client from an allowed origin. Inbound frames are size-limited (`max_message_size` and `max_decompressed_size` in `src/config_defaults.py`); oversized frames close the socket with `4019 MESSAGE_TOO_BIG`.

### Connect, identify, and heartbeat

```javascript
class PlexiGateway {
  constructor({ gatewayUrl, intents, onEvent }) {
    this.gatewayUrl = gatewayUrl;   // ws(s)://<host>/gateway
    this.intents = intents;
    this.onEvent = onEvent;
    this.ws = null;
    this.seq = null;
    this.sessionId = null;
    this.heartbeat = null;
    this.lastAck = 0;
  }

  async connect() {
    // A gateway ticket is single-use: mint one for every (re)connect.
    const { ticket } = await api.request('POST', '/auth/ws-ticket', {});
    this.ticket = ticket;
    this.ws = new WebSocket(this.gatewayUrl);

    this.ws.onmessage = (event) => this.handle(JSON.parse(event.data));
    this.ws.onclose = (event) => {
      clearInterval(this.heartbeat);
      // Only resumable close codes should be resumed; see close-codes.md.
      if (this.sessionId && event.code !== 4004 && event.code !== 4013 &&
          event.code !== 4014) {
        this.resume();
      } else {
        this.sessionId = null;
        setTimeout(() => this.connect(), 5000);
      }
    };
  }

  handle(payload) {
    if (typeof payload.s === 'number') this.seq = payload.s;
    switch (payload.op) {
      case 10: // HELLO
        if (this.sessionId) this.resume();
        else this.identify();
        this.startHeartbeat(payload.d.heartbeat_interval);
        break;
      case 0: // DISPATCH
        if (payload.t === 'READY') this.sessionId = payload.d.session_id;
        if (payload.t === 'RESUMED') this.sessionId = payload.d.session_id;
        this.onEvent(payload.t, payload.d);
        break;
      case 11: // HEARTBEAT_ACK
        this.lastAck = Date.now();
        break;
      case 9: // INVALID_SESSION: d === true means resumable
        clearInterval(this.heartbeat);
        if (payload.d) this.resume();
        else { this.sessionId = null; this.identify(); }
        break;
      case 7: // RECONNECT
        this.ws.close();
        break;
    }
  }

  send(op, d) { this.ws.send(JSON.stringify({ op, d })); }

  identify() {
    this.send(2, {
      token: this.ticket,
      intents: this.intents,
      properties: { os: 'web', browser: 'custom-client', device: 'browser' },
    });
  }

  resume() {
    this.send(6, {
      token: this.ticket,
      session_id: this.sessionId,
      seq: this.seq,
    });
  }

  startHeartbeat(interval) {
    clearInterval(this.heartbeat);
    this.heartbeat = setInterval(
      () => this.send(1, this.seq),   // null until the first dispatch
      interval,
    );
  }
}
```

`HELLO.d.heartbeat_interval` defaults to 45000 ms (`websocket.heartbeat_interval_ms` in `src/config_defaults.py`). Missing two heartbeats closes the connection with `SESSION_TIMED_OUT`. The server acknowledges each heartbeat with `HEARTBEAT_ACK`. `RESUME` needs the same `session_id` (from the `READY` dispatch) and the last sequence number; a server that cannot resume sends `INVALID_SESSION` with `d: false`. See [Connection](../websocket/connection.md) and [Close codes](../websocket/close-codes.md).

### Choose intents

Intents are a bitfield (`GatewayIntent` in `src/core/events/types.py`):

```javascript
const Intents = {
  GUILDS: 1 << 0,
  GUILD_MEMBERS: 1 << 1,
  GUILD_BANS: 1 << 2,
  GUILD_EMOJIS: 1 << 3,
  GUILD_INTEGRATIONS: 1 << 4,
  GUILD_WEBHOOKS: 1 << 5,
  GUILD_INVITES: 1 << 6,
  GUILD_VOICE_STATES: 1 << 7,
  GUILD_PRESENCES: 1 << 8,
  GUILD_MESSAGES: 1 << 9,
  GUILD_MESSAGE_REACTIONS: 1 << 10,
  GUILD_MESSAGE_TYPING: 1 << 11,
  DIRECT_MESSAGES: 1 << 12,
  DIRECT_MESSAGE_REACTIONS: 1 << 13,
  DIRECT_MESSAGE_TYPING: 1 << 14,
  MESSAGE_CONTENT: 1 << 15,
  SCHEDULED_EVENTS: 1 << 16,
  THREADS: 1 << 17,
  AUTOMOD: 1 << 18,
  AUDIT_LOG: 1 << 19,
  ARTIFACTS: 1 << 20,
  SUMS: 1 << 21,
};

// GatewayIntent.default_intents(): all non-privileged bits, ARTIFACTS and SUMS included.
const intents = 3178237;
```

`GUILD_MEMBERS`, `GUILD_PRESENCES`, and `MESSAGE_CONTENT` are privileged (`GatewayIntent.privileged_intents()`), and any mask containing them is refused at `IDENTIFY` with `4014`; the gateway has no approval path. Invalid intents close the socket with `4013`. See [Gateway intents](../websocket/intents.md).

### Gateway opcodes

From `GatewayOpcode` in `src/api/websocket/opcodes.py`; the full reference is [Gateway opcodes](../websocket/opcodes.md).

| Op | Name | Direction | Purpose |
| --- | --- | --- | --- |
| `0` | `DISPATCH` | Server → client | Event with `t`, `s`, `d` |
| `1` | `HEARTBEAT` | Client → server | Keep-alive with last sequence (or `null`) |
| `2` | `IDENTIFY` | Client → server | Authenticate a new session |
| `3` | `PRESENCE_UPDATE` | Client → server | Update presence |
| `4` | `VOICE_STATE_UPDATE` | Client → server | Update voice state |
| `6` | `RESUME` | Client → server | Resume with `token`, `session_id`, `seq` |
| `7` | `RECONNECT` | Server → client | Reconnect and resume |
| `8` | `REQUEST_GUILD_MEMBERS` | Client → server | Request member chunks |
| `9` | `INVALID_SESSION` | Server → client | `d: true` resumable, `d: false` not |
| `10` | `HELLO` | Server → client | `heartbeat_interval` |
| `11` | `HEARTBEAT_ACK` | Server → client | Acknowledge heartbeat |
| `12`, `13` | `SERVER_STATUS`, `VERSION_CHECK` | Extension | Status / version check |
| `20`–`26` | Voice signaling | Client ↔ server | WebRTC connect, SDP, ICE, speaking, quality |
| `30`, `31` | `INTERACTION_CREATE`, `INTERACTION_RESPONSE` | Client ↔ server | Application interactions |
| `40`, `41` | `TYPING_START`, `TYPING_STOP` | Client → server | Typing indicators |
| `50` | `RATCHET_UPDATE` | Client ↔ server | Channel encryption ratchet update |
| `60`–`63` | `ARTIFACT_SUBSCRIBE`, `ARTIFACT_UNSUBSCRIBE`, `ARTIFACT_OP`, `ARTIFACT_SYNC` | Client ↔ server | Live artifact fabric |
| `64`–`67` | `SUM_SUBSCRIBE`, `SUM_UNSUBSCRIBE`, `SUM_OP`, `SUM_SYNC` | Client ↔ server | PlexiSum workbook fabric |
| `68` | `ARTIFACT_OP_REJECTED` | Server → client | Stale operation refused; re-sync and re-base |

An echo of a server-only opcode is soft-rejected; an unknown opcode closes with `4001 UNKNOWN_OPCODE`.

## Manage local state

Keep a normalized store and refresh it from gateway dispatches. A minimal shape:

```javascript
const AppState = {
  currentUser: null,
  servers: [],
  channels: {},
  messages: {},
  members: {},
  relationships: [],
  currentServer: null,
  currentChannel: null,
};
```

### Cache with IndexedDB

```javascript
const DB_NAME = 'PlexichatCache';
const DB_VERSION = 1;

function initDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
    request.onupgradeneeded = (event) => {
      const db = event.target.result;
      if (!db.objectStoreNames.contains('messages')) {
        const store = db.createObjectStore('messages', { keyPath: 'id' });
        store.createIndex('channel_id', 'channel_id', { unique: false });
        store.createIndex('created_at', 'created_at', { unique: false });
      }
      if (!db.objectStoreNames.contains('servers')) {
        db.createObjectStore('servers', { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains('channels')) {
        db.createObjectStore('channels', { keyPath: 'id' });
      }
    };
  });
}

async function cacheMessages(db, channelId, messages) {
  const store = db.transaction('messages', 'readwrite').objectStore('messages');
  for (const message of messages) store.put({ ...message, channel_id: channelId });
}

async function getCachedMessages(db, channelId, limit = 50) {
  const store = db.transaction('messages', 'readonly').objectStore('messages');
  const rows = await new Promise((resolve) => {
    const request = store.index('channel_id').getAll(channelId);
    request.onsuccess = () => resolve(request.result || []);
  });
  return rows.sort((a, b) => a.created_at - b.created_at).slice(-limit);
}
```

Invalidate on dispatch: append `MESSAGE_CREATE` / `MESSAGE_UPDATE`, remove on `MESSAGE_DELETE`, refresh the server list on `GUILD_CREATE` / `GUILD_DELETE`, and update users on `USER_UPDATE`. Bump `DB_VERSION` when the schema changes.

## Message content and encryption

`MessageResponse.content` is a string (`src/api/schemas/messages.py`); `MessageCreateRequest.content` is limited to 4000 characters and at least one of `content`, `attachments`, `embeds`, or `poll` is required. Standard REST and gateway clients render the `content` they receive directly — there is no client-side PBKDF2 derivation from a user ID and session token to implement.

Server-side storage encryption uses Plexichat's own key hierarchy (see the `encryption` section of `src/config_defaults.py`). There is also an optional licensed channel ratchet: `channel_ratchet_encryption` gates the encrypted send/edit path, while `GET /api/v1/channels/{channel_id}/ratchet` is a read-only endpoint that returns the active interval's base64-wrapped `start_key` and context tag so an authorized client can decrypt historical channel content offline. On an unlicensed server that endpoint still returns `200` with `enabled: false` and `interval: null`. `GET /api/v1/channels/{channel_id}/ratchet/intervals` lists older intervals for messages from a rotation the client missed. Ratchet ID fields are serialized as strings, and a `RATCHET_UPDATE` (`50`) gateway frame signals changes.

## Data types

### Snowflake IDs

IDs are 64-bit snowflakes and serialize as **strings** in JSON (`SnowflakeID` in `src/api/schemas/common.py`), because a JavaScript `Number` cannot represent them exactly. Generation in `src/core/messaging/services/base.py` is:

```text
((timestamp - 1420070400000) << 22) | (machine_id << 12) | counter
```

So to recover the timestamp in a browser:

```javascript
function snowflakeToDate(id) {
  const millis = (BigInt(id) >> 22n) + 1420070400000n;
  return new Date(Number(millis));
}
```

### Timestamps

`created_at`, `edited_at`, `expires_at`, and similar fields are Unix timestamps in milliseconds (`int` in the schemas):

```javascript
const date = new Date(message.created_at);
```

## Rate limits

Defaults from `src/config_defaults.py` (`rate_limiting`, mirrored by the enforcement fallbacks):

| Scope | Requests | Window | Burst |
| --- | --- | --- | --- |
| Global | 25,000 | 60 s | 5,000 |
| User | 10,000 | 60 s | 2,500 |
| IP | 5,000 | 60 s | 1,500 |
| User hourly | 300,000 | 3,600 s | — |
| User daily | 5,000,000 | 86,400 s | — |

A `429` response uses the standard error envelope and carries `Retry-After`. Back off with jitter rather than retrying immediately:

```javascript
async function withRetry(fn, maxRetries = 3) {
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      return await fn();
    } catch (error) {
      if (error.status !== 429 || attempt === maxRetries) throw error;
      const seconds = error.retryAfter || Math.min(2 ** attempt, 30);
      await new Promise((resolve) => setTimeout(resolve,
        (seconds + Math.random()) * 1000));
    }
  }
}
```

See [Rate limits](../rate-limits.md) for the configured tiers and response headers.

## Runtime client configuration and theming

The backend writes a runtime `config.js` into the client distribution on install (`src/config_defaults.py`, `src/static_client/config.py`). The bundled image exposes the same shape at `/config.js` (`docker/runtime/client-config.js`):

```javascript
window.PLEXICHAT_CONFIG = {
  serverUrl: "http://localhost:8000",
  hideServerField: false,
  defaultTheme: "ocean",
  version: "1.0.0a253"
};
```

Read it once at startup and derive both endpoints; with an empty `public_server_url`, the backend fills `{origin}` from the request `Host`/`Origin` header, and in Docker `PLEXICHAT_PUBLIC_SERVER_URL` can pin it:

```javascript
const cfg = window.PLEXICHAT_CONFIG ?? { serverUrl: 'http://localhost:8000' };
const origin = cfg.serverUrl.replace(/\/$/, '');
const REST = `${origin}/api/v1`;
const GATEWAY = `${origin.replace(/^http/, 'ws')}/gateway`;
```

`defaultTheme` is the runtime-configured initial theme. The backend does not define a client theme CSS API — theme presentation belongs to your own UI. See [Static client serving](../features/static-client.md) and [Static client configuration](../deployment/configuration/config-static-client.md).

## Put it together

```javascript
async function main() {
  const api = new PlexiAPI({ baseUrl: REST });           // browser cookie flow
  const session = await api.request('POST', '/auth/login',
    { username: 'johndoe', password: 'SecurePass123!' });

  if (session.status === 'two_factor_required') {
    await api.request('POST', '/auth/2fa', {
      challenge_token: session.challenge_token,
      code: prompt('2FA code'),
    });
  }

  AppState.currentUser = (await api.getUser());
  const db = await initDB();

  const gateway = new PlexiGateway({
    gatewayUrl: GATEWAY,
    intents,
    onEvent: async (type, data) => {
      if (type === 'MESSAGE_CREATE' && data.channel_id === AppState.currentChannel) {
        AppState.messages[data.channel_id]?.push(data);
        await cacheMessages(db, data.channel_id, [data]);
      }
      if (type === 'GUILD_CREATE') await api.getServers().then(s => AppState.servers = s);
    },
  });
  await gateway.connect();

  AppState.servers = await api.getServers();
  AppState.currentChannel = '123456789012345678';
  AppState.messages[AppState.currentChannel] = await withRetry(() =>
    api.getMessages(AppState.currentChannel));
  await cacheMessages(db, AppState.currentChannel,
    AppState.messages[AppState.currentChannel]);

  return { api, gateway, db };
}

main().catch(console.error);
```

## API reference and local testing

The canonical schema is the server's OpenAPI document at `/openapi.json`, rendered at `/docs` (Swagger UI) and `/redoc`; a detailed documentation site is served at `/docs/api`. These paths come from `src/api/config.py` and `src/api/routes/docs/config.py` and can be disabled by configuration. See the [API reference](../api/index.md).

| Group | Prefix |
| --- | --- |
| Authentication | `/api/v1/auth/*` |
| Users and presence | `/api/v1/users/*` (including `/users/@me` and `/users/{id}/presence`) |
| Servers | `/api/v1/servers/*` |
| Channels | `/api/v1/channels/*` |
| Messages | `/api/v1/channels/{id}/messages` |
| Channel ratchet | `/api/v1/channels/{id}/ratchet` |
| Voice | `/api/v1/voice/*` |
| Webhooks | `/api/v1/webhooks/*` |
| Relationships | `/api/v1/relationships/*` |

Run a local server and point the client at it:

```bash
cd plexichat
python main.py

# REST:    http://localhost:8000/api/v1
# Gateway: ws://localhost:8000/gateway
```
