# WebSocket gateway

The Plexichat gateway is a real-time event stream and a signaling channel. Clients receive dispatched events and send heartbeats, identification, presence, typing, voice, ratchet, artifact, and PlexiSum frames over a single WebSocket connection.

This page is the lifecycle overview. For payload-level detail see [Connection](connection.md), [Events](events.md), [Intents](intents.md), [Opcodes](opcodes.md), and [Close codes](close-codes.md). Every claim here is taken from the committed backend source, which is named inline.

## Endpoint and handshake

The gateway is mounted at **`/gateway`** by [`src/api/websocket/gateway.py`](../../src/api/websocket/gateway.py). There is no separate gateway port: use `ws://<host>:<port>/gateway` (or `wss://...` behind TLS) from the same server that serves the API. `{{WEBSOCKET_URL}}` is one of the placeholders replaced by [`src/api/routes/docs/renderer.py`](../../src/api/routes/docs/renderer.py) (it renders `docs.websocket_url`, default `wss://your-plexichat-host.example/gateway`); the server itself listens on `ws://127.0.0.1:8000/gateway` with the committed defaults ([`src/config_defaults.py`](../../src/config_defaults.py)).

Before the upgrade is accepted, `validate_handshake()` in [`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py) applies three gates:

*   **Origin allowlist.** `websocket.allowed_origins` wins when configured; otherwise `api.cors_origins` is reused. Wildcard entries are ignored, and a browser request fails closed when no allowlist exists. A client that sends no `Origin` is treated as non-browser and is allowed past this gate — authentication still happens at `IDENTIFY`.
*   **Well-formed ticket.** A `token` on the handshake URL must pass `validate_ticket()`. This is a shape check; authoritative verification happens at `IDENTIFY`.
*   **Per-IP flood limit.** `websocket.handshake_rate_limit_per_minute` (falling back to `websocket.rate_limit_per_minute`, default `120`) bounds upgrades in a 60-second sliding window.

Rejection closes the socket with `1008` (policy violation) or `1013` (try again later) before any frames are exchanged. See [Connection](connection.md#connection-lifecycle) for the full sequence.

## Lifecycle

A normal session follows these steps:

1.  Open a WebSocket connection to `/gateway`.
2.  Receive `HELLO` (`op: 10`) containing `heartbeat_interval` in milliseconds (config default `45000`).
3.  Send `IDENTIFY` (`op: 2`) with an `Authorization`-style token ticket, an `intents` integer, and optional `properties` / `compress` fields.
4.  Receive `DISPATCH` (`op: 0`, `t: "READY"`) with a `session_id` and sequence `s`. Save both.
5.  Send `HEARTBEAT` (`op: 1`) on the interval from `HELLO` and expect `HEARTBEAT_ACK` (`op: 11`). Liveness is checked against twice the interval, so missing two intervals closes the connection with `4009` ([`src/api/websocket/connection.py`](../../src/api/websocket/connection.py)).
6.  Consume `DISPATCH` events for the intents you requested.
7.  Resume with `RESUME` (`op: 6`) after a drop, providing `token`, `session_id`, and the last `s`. Success yields `DISPATCH` with `t: "RESUMED"` plus replayed events; failure yields `INVALID_SESSION` (`op: 9`, `d: false`), after which you must send a fresh `IDENTIFY`.

Sessions have an inactivity timeout (`websocket.session_timeout_ms`, default `60000`) and an absolute lifetime cap of 7 days ([`src/api/websocket/session.py`](../../src/api/websocket/session.py)). Privileged intent bits are stripped on RESUME rather than restored. For exact frame shapes see [Gateway connection flow](connection.md#resume-a-session).

### READY payload caveat

The committed `READY` data builder returns `v`, `user`, `guilds`, `session_id`, `resume_gateway_url`, and `application` ([`src/api/websocket/handlers/connection.py`](../../src/api/websocket/handlers/connection.py)). In the current server `resume_gateway_url` is the literal static value `"wss://gateway.example.com"` — it is **not** a per-session URL and must not be used as a reconnect target. Resume by reopening `/gateway` and sending `RESUME` with your saved `session_id` and `s`.

## Payload shape

Every gateway frame uses the same envelope:

```json
{"op": 0, "d": {}, "s": 1, "t": "MESSAGE_CREATE"}
```

| Field | Meaning |
|---|---|
| `op` | Integer opcode identifying the action. See [Gateway opcodes](opcodes.md). |
| `d` | Event or command data; its schema depends on `op` and `t`. |
| `s` | Sequence number, present on dispatch frames (`op: 0`) and on the sequenced `RATCHET_UPDATE` frame (`op: 50`). Save the highest value you receive for resume. |
| `t` | Dispatch event name, present when `op` is `DISPATCH`, for example `MESSAGE_CREATE`. |

Sequence numbers let you detect gaps. On reconnect you pass the last `s` you observed in `RESUME`; missed events are replayed when the session is still resumable.

## Opcode families

The full set is defined in `GatewayOpcode` in [`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py):

*   **Core lifecycle** — `DISPATCH` (`0`), `HEARTBEAT` (`1`), `IDENTIFY` (`2`), `RESUME` (`6`), `RECONNECT` (`7`), `REQUEST_GUILD_MEMBERS` (`8`), `INVALID_SESSION` (`9`), `HELLO` (`10`), `HEARTBEAT_ACK` (`11`).
*   **Presence and voice state** — `PRESENCE_UPDATE` (`3`), `VOICE_STATE_UPDATE` (`4`).
*   **Server status** — `SERVER_STATUS` (`12`), `VERSION_CHECK` (`13`).
*   **Voice signaling** — `VOICE_CONNECT` (`20`), `VOICE_DISCONNECT` (`21`), `VOICE_SDP_OFFER` (`22`), `VOICE_SDP_ANSWER` (`23`), `VOICE_ICE_CANDIDATE` (`24`), `VOICE_SPEAKING` (`25`), `VOICE_QUALITY` (`26`).
*   **Interactions** — `INTERACTION_CREATE` (`30`), `INTERACTION_RESPONSE` (`31`).
*   **Typing** — `TYPING_START` (`40`), `TYPING_STOP` (`41`).
*   **Encryption ratchet** — `RATCHET_UPDATE` (`50`) for channel-level key rotations.
*   **Artifacts fabric** — `ARTIFACT_SUBSCRIBE` (`60`), `ARTIFACT_UNSUBSCRIBE` (`61`), `ARTIFACT_OP` (`62`), `ARTIFACT_SYNC` (`63`), `ARTIFACT_OP_REJECTED` (`68`).
*   **PlexiSum fabric** — `SUM_SUBSCRIBE` (`64`), `SUM_UNSUBSCRIBE` (`65`), `SUM_OP` (`66`), `SUM_SYNC` (`67`).

`SERVER_ONLY_OPCODES` in the same file is derived as every known opcode **not** in `CLIENT_OPCODES`. That means server-push frames such as `DISPATCH`, `HELLO`, `HEARTBEAT_ACK`, `RECONNECT`, `INVALID_SESSION`, `ARTIFACT_SYNC`, `SUM_SYNC`, and `ARTIFACT_OP_REJECTED` must never be echoed by a client: `coerce_opcode()` rejects booleans, strings, and unknown integers before the handler sees them. See [Gateway opcodes](opcodes.md) for directions and payloads.

## Events and intents

*   Application data arrives as dispatch events (`op: 0`, `t` set). The catalog in [Gateway events](events.md) covers session, message and reaction, channel and guild, presence and typing, voice, invites and threads, relationships, notifications, ratchet updates, and artifact/workbook events.
*   You select event families with the `intents` bitmask in `IDENTIFY`; omitting a bit withholds matching events. `validate_intents()` in [`src/api/websocket/intents.py`](../../src/api/websocket/intents.py) requires a non-negative, non-boolean integer with no unknown bits; the maximum defined mask is `4194303`. Privileged bits — `GUILD_MEMBERS` (`1<<1`), `GUILD_PRESENCES`, and `MESSAGE_CONTENT` (`1<<15`) — are rejected with `4014`, while other invalid masks use `4013` ([`src/core/events/types.py`](../../src/core/events/types.py)). Artifacts need `ARTIFACTS` (`1<<20`) and PlexiSum workbooks need `SUMS` (`1<<21`); both are on by default. See [Gateway intents](intents.md) for the full bit table.

## Flow control and disconnects

*   Inbound frames are rate-limited per opcode per connection — for example `IDENTIFY` and `RESUME` at 5 per 10s and `HEARTBEAT` at 10 per 10s ([`src/api/websocket/handlers/__init__.py`](../../src/api/websocket/handlers/__init__.py)). Over-budget frames are **silently dropped**, not closed. Excess simultaneous logins are closed with `4008`.
*   Close codes come from `GatewayCloseCode` in [`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py). The resumable set is `4000`, `4001`, `4002`, `4003`, `4005`, `4007`, `4008`, `4009`, and `4019`; everything else is not resumable. On a resumable close, reconnect and send `RESUME`. On a non-resumable close, obtain a fresh token and send `IDENTIFY`. Handshake rejections use `1008` / `1013` from [`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py).
*   A single auth-session revocation closes only the sockets bound to that session ([`src/api/websocket/connection.py`](../../src/api/websocket/connection.py)).

See [Gateway close codes](close-codes.md) for the complete table and recovery steps.

## Minimal client example

The following browser snippet opens the gateway, identifies, heartbeats, and prints dispatch frames. Replace the token with one issued by your deployment:

```javascript
const token = "<your token>";
let heartbeatTimer = null;
let lastSeq = null;

const ws = new WebSocket("ws://127.0.0.1:8000/gateway");
ws.onopen = () => console.log("connected");

ws.onmessage = (event) => {
  const frame = JSON.parse(event.data);
  if (frame.s != null) lastSeq = frame.s;

  if (frame.op === 10) {                 // HELLO
    ws.send(JSON.stringify({             // IDENTIFY
      op: 2,
      d: { token, intents: 0, properties: { client: "example" } }
    }));
    heartbeatTimer = setInterval(() => {
      ws.send(JSON.stringify({ op: 1, d: lastSeq })); // HEARTBEAT
    }, frame.d.heartbeat_interval);
  } else if (frame.op === 0) {           // DISPATCH
    console.log(frame.t, frame.d);
  } else if (frame.op === 9) {           // INVALID_SESSION
    clearInterval(heartbeatTimer);
    console.error("session invalid; send a fresh IDENTIFY");
  }
};

ws.onclose = (event) => {
  clearInterval(heartbeatTimer);
  console.log("closed", event.code, event.reason);
};
```

Practical notes: `intents: 0` requests no event families, so you will receive `READY` but few application events until you set real bits. A bare socket with no `IDENTIFY` is not authenticated and will be closed. Use `wss://` in production.

## Next steps

*   Follow [Gateway connection flow](connection.md) to implement identify, heartbeat, and resume.
*   Handle dispatch payloads from [Gateway events](events.md) and filter them with [Gateway intents](intents.md).
*   Send and receive signaling frames described in [Gateway opcodes](opcodes.md).
*   Recover from disconnects using [Gateway close codes](close-codes.md).
*   For browser-side diagnostics, see [Client troubleshooting](../troubleshooting/client-troubleshooting.md).
