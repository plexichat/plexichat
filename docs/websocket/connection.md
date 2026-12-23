# Gateway connection flow

This page is the end-to-end guide to the Plexichat WebSocket gateway: the URL
you dial, the `HELLO`/`IDENTIFY` handshake, heartbeats and acknowledgements,
dispatch sequence numbers, resuming a session, rate limits, and close codes.

The authoritative implementation is in `src/api/websocket/gateway.py` (endpoint
and receive loop), `src/api/websocket/handlers/connection.py` (`IDENTIFY`,
`HEARTBEAT`, `RESUME`), `src/api/websocket/dispatcher.py` (`HELLO`, ACKs, replay),
`src/api/websocket/session.py` (session and replay window),
`src/api/websocket/opcodes.py` (opcodes and close codes), and
`src/api/websocket/boundaries.py` (inbound validation). For reference tables,
see [Opcodes](opcodes.md), [Events](events.md), [Intents](intents.md), and
[Close codes](close-codes.md). Start with the [gateway overview](index.md).

## Before you begin

### Gateway URL

The endpoint is declared as `@router.websocket("/gateway")` in `gateway.py` and
its router is registered **without** an API prefix. The socket path is therefore
`/gateway`, not `/api/v1/gateway`. Documentation pages render the
`{{WEBSOCKET_URL}}` placeholder to your deployment's runtime URL
(`ws://` or `wss://` + host + `/gateway`) through
`src/api/routes/docs/renderer.py`; use the URL shown in your docs. REST health
probes (`GET /api/v1/health`, `GET /api/v1/ready`) are separate and are not part
of the gateway handshake.

Before the ASGI upgrade, `validate_handshake()` in
`src/api/websocket/handshake.py` rejects a browser `Origin` that is not on the
allowlist with close `1008` (policy violation), and throttles handshake floods
to a default of 120 attempts per minute per client IP with close `1013` (try
again later). A `token` query parameter is allowed but is only checked for shape;
authentication still happens at `IDENTIFY`. Clients that send no `Origin`
(non-browser clients) pass the origin gate.

### Credentials and token types

`AuthManager.verify_token()` accepts exactly three credential shapes, and
`validate_ticket()` in `boundaries.py` first constrains the `token` you send in
`IDENTIFY`/`RESUME` to 1–4096 characters from the URL-safe set
(`A-Z a-z 0-9 . _ ~ + / : = @ -`):

| Token type | Shape | Gateway behavior |
|------------|-------|------------------|
| Session access token | `{session_id}.{secret}` | Normal interactive-user bearer token. Reusable until revoked or expired. |
| Bot token | `bot.{bot_id}.{secret}` | Verified, but the socket is bound to the **bot's own account**, not the owner's. A bot verdict without a distinct bot account is rejected. |
| WS ticket | `wst.{ticket_id}.{secret}` | Short-lived (60 s) and **single-use**. Mint one with `POST /api/v1/auth/ws-ticket` from an authenticated interactive session; the long-lived bearer token is never handed to the socket. |

A `wst.` ticket is consumed on the first successful verification, so use a
**fresh ticket for every `IDENTIFY` and every `RESUME`** if you authenticate
with tickets. A session access token is not single-use and may be reused for
both. Bot tokens and tickets carry no auth-session binding; session access
tokens and tickets carry the verified auth session id, which is recorded on the
socket so a single-session revocation can close only that session's sockets.

### Intents

`IDENTIFY` accepts an integer `intents` mask. `validate_intents()` rejects
booleans, non-integers, negatives, values above `4194303` (`GatewayIntent.all_intents()`),
and bits outside the defined `GatewayIntent` set, each giving close
`4013 INVALID_INTENTS`. Omit `intents` to use the server default of `3178237`
(non-privileged bits only, including `ARTIFACTS` and `SUMS`); send `0` to
subscribe to no dispatched events.

The three privileged bits — `GUILD_MEMBERS` (`1<<1`), `GUILD_PRESENCES` (`1<<8`),
and `MESSAGE_CONTENT` (`1<<15`) — are **always refused** at IDENTIFY with close
`4014 DISALLOWED_INTENTS`. This server has no runtime approval path that would
permit them, even though the bits are syntactically valid. See
[Intents](intents.md) for the full bit table and filtering rules.

### Frame envelope and bounds

Every gateway frame is a JSON object. Dispatch frames use four fields; other
opcodes use `op` and `d`:

```json
{"op": 0, "d": {}, "s": 1, "t": "MESSAGE_CREATE"}
```

| Field | Meaning |
|-------|---------|
| `op` | Required integer [opcode](opcodes.md). |
| `d` | Payload object (or scalar for some server frames). |
| `s` | Per-connection, monotonically increasing sequence number; set on `DISPATCH` and on the sequenced `RATCHET_UPDATE` (`op: 50`) frame. Save it for resume. |
| `t` | Dispatch event name, set when `op` is `0` and on `RATCHET_UPDATE` (`op: 50`). |

A missing `op`, a non-object frame, or invalid JSON is closed with `4002
DECODE_ERROR`. An unrecognized opcode is closed with `4001 UNKNOWN_OPCODE`.
Inbound text and binary frames are both accepted; a raw frame larger than the
configured ceiling is closed with `4019 MESSAGE_TOO_BIG` before it is decoded.
The hard ceilings in `boundaries.py` are 256 KiB per raw frame (operators may
lower this, never raise it), 1 MiB after decompression, nesting depth 12, 128
keys or list items, and 64 KiB per string.

## Connection lifecycle

1. The HTTP upgrade must pass `validate_handshake()` (origin, token shape,
   flood limit), then the server calls `websocket.accept()`.
2. The server creates a `Connection`, sets its state to `CONNECTED`, and sends
   `HELLO` (`op: 10`).
3. You send `IDENTIFY` (`op: 2`) or `RESUME` (`op: 6`). Success moves the socket
   to `READY`.
4. You heartbeat at the negotiated interval and consume `DISPATCH` (`op: 0`)
   events filtered by your intents.
5. On disconnect the server cancels the heartbeat monitor, flushes queued
   frames, unregisters the connection, clears voice/typing state, dispatches an
   offline presence only when your last connection drops, and drops only that
   connection's artifact/workbook subscriptions. The server-side session is
   kept so you can resume.

Security revocations are enforced server-side too: `close_user_gateway_connections()`
in `src/core/auth/gateway_revocation.py` schedules closure of matching sockets
on every worker (with a non-resumable close), and a revoked auth session closes
only the sockets bound to that session.

## Receive HELLO

Immediately after accepting the socket, `gateway.py` calls
`dispatcher.send_hello()`, which writes:

```json
{"op": 10, "d": {"heartbeat_interval": 45000}}
```

`heartbeat_interval` is in milliseconds. The default is `45000` (45 seconds),
coming from `SessionManager.heartbeat_interval_ms`. Use the value you actually
receive rather than hard-coding it.

## Identify

Send `IDENTIFY` (`op: 2`) once, after `HELLO` and before any other opcode except
`HEARTBEAT`:

```json
{
  "op": 2,
  "d": {
    "token": "SESSION_TOKEN_OR_WST_TICKET",
    "intents": 3178237,
    "properties": {"os": "linux", "browser": "example", "device": "cli"},
    "compress": false
  }
}
```

| Field | Required | Validation in `handlers/connection.py` / `boundaries.py` |
|-------|----------|-----------------------------------------------------------|
| `token` | Yes | Must pass `validate_ticket()` shape and `AuthManager.verify_token()`. Invalid → `4004 AUTHENTICATION_FAILED`. |
| `intents` | No | Integer mask in `0..4194303` with no undefined bits, and no privileged bits. Invalid → `4013`; privileged → `4014`. Defaults to `3178237`. |
| `properties` | No | Object with at most 16 keys; keys and string values at most 256 characters. Invalid → `4002 DECODE_ERROR`. Defaults to `{}`. |
| `compress` | No | Any truthy value enables zlib compression of **outbound** frames: each frame becomes a binary message ending in a `Z_SYNC_FLUSH` boundary, so decompress with a persistent `zlib.decompressobj()`. Defaults to `false`. |

`properties` is telemetry only. Token IP/User-Agent binding uses the transport
`User-Agent` header, never a client-supplied property.

Failure closes:

* Missing/invalid token, or verification failure → `4004 AUTHENTICATION_FAILED`.
* Invalid `intents` type, range, or undefined bits → `4013 INVALID_INTENTS`.
* Any privileged intent bit → `4014 DISALLOWED_INTENTS`.
* `IDENTIFY` on a socket already in `READY` → `4005 ALREADY_AUTHENTICATED`.
* Per-user connection cap already reached (default 5 live sockets) → `4008
  RATE_LIMITED`.
* Empty/invalid `d` or invalid `properties` → `4002 DECODE_ERROR`.

On success the handler dispatches `READY` as `op: 0`. The first dispatch uses
`s: 1`; `d` contains `v`, `user` (with `presence.status`), `guilds`, `session_id`,
`resume_gateway_url`, and `application`:

```json
{
  "op": 0,
  "t": "READY",
  "s": 1,
  "d": {
    "v": 10,
    "user": {
      "id": "123456789012345670",
      "username": "ada",
      "discriminator": "0",
      "avatar": null,
      "bot": false,
      "presence": {"status": "online"}
    },
    "guilds": [{"id": "123456789012345677", "name": "PlexiChat", "unavailable": false}],
    "session_id": "abc123def456",
    "resume_gateway_url": "wss://gateway.example.com",
    "application": {"id": "123456789012345670", "flags": 0}
  }
}
```

`session_id` is a random 32-hex-character value generated by
`SessionManager.generate_session_id()`. Keep it, together with the last `s` you
saw, to resume. In the current server `resume_gateway_url` is a static
placeholder (`wss://gateway.example.com`), not a per-session host: reconnect to
the same gateway URL you used originally.

## Heartbeats and acknowledgements

Starting after `IDENTIFY`, send `HEARTBEAT` (`op: 1`) at the interval from
`HELLO`:

```json
{"op": 1, "d": 42}
```

Set `d` to the last sequence number you received (or `null` before your first
dispatch). The field is a convention only: `handle_heartbeat()` uses the frame
purely as a liveness signal and does not inspect `d`.

The server answers with `HEARTBEAT_ACK` (`op: 11`), which has no other fields:

```json
{"op": 11}
```

`Connection.is_alive` treats a socket as dead once no heartbeat has been
received for twice the negotiated interval. `_heartbeat_monitor()` in
`gateway.py` checks on every interval and closes with `4009 SESSION_TIMED_OUT`
after two consecutive misses. Do not send heartbeats faster than the interval:
`HEARTBEAT` is throttled to 10 frames per 10 seconds per connection and excess
frames are dropped. There is no server-measured round-trip time in `READY`;
`Connection.latency_ms` is the server's own receive-to-ACK write interval.

## Dispatch events and sequence numbers

Application data arrives as `DISPATCH` (`op: 0`) with `t` and a per-connection,
monotonically increasing `s`. Save the highest `s` you have processed. Events
are filtered by your intents at send time, and message-body fields can be
blanked on the wire if you did not request the matching content intent. The
full event catalog and ordering rules are in [Events](events.md).

## Resume a session

If the connection drops with a [resumable close code](close-codes.md),
open a new socket, wait for `HELLO`, then send `RESUME` (`op: 6`):

```json
{
  "op": 6,
  "d": {
    "token": "FRESH_TOKEN_OR_TICKET",
    "session_id": "abc123def456",
    "seq": 42
  }
}
```

* `token` — a credential for the same user. If you used a `wst.` ticket at
  IDENTIFY, mint a new one; the old ticket has been consumed.
* `session_id` — the value from `READY`; it must be a 1–128 character hex string
  (`validate_session_id()`).
* `seq` — an integer in `0..1000000` (`bounded_resume_sequence()`); booleans are
  rejected, and an omitted `seq` defaults to `0`.

Any validation, token, ownership, or session-lookup failure is answered with an
`INVALID_SESSION` frame rather than a close:

```json
{"op": 9, "d": false}
```

`d: false` means the session is not resumable — authenticate again with a fresh
`IDENTIFY`. The gateway's `send_invalid_session()` helper can also emit `d:
true` (retryable), but the connection handler currently emits `false` for every
failure.

On success the server replies:

```json
{"op": 0, "t": "RESUMED", "s": 42, "d": {}}
```

`s` is the session's current sequence; it is never moved backwards. The gateway
then calls `replay_events()` and re-sends only buffered frames whose `s` is
greater than the `seq` you supplied. Replay is bounded to the newest 100 events
and 8 MiB total, and each private frame is re-checked against your current
channel or server membership before it is sent, so a frame recorded before a
permission loss is not replayed afterwards.

If your `seq` is older than the replay window (frames after it have already
been evicted, dropped, or pruned), the resume is refused with
`INVALID_SESSION` and `d: false` rather than replaying a partial window; start
over with `IDENTIFY`. A `seq` at or above the session's current sequence is
accepted as a lower bound and never moves the session backwards.

A session can be resumed while it is inactive for less than 60 seconds
(`session_timeout_ms`) and younger than its absolute 7-day lifetime
(`MAX_SESSION_LIFETIME_MS`). The same per-user connection cap applies to resume.

## Reconnect and server-side closures

`RECONNECT` (`op: 7`) is defined in `opcodes.py` and can be sent with
`dispatcher.send_reconnect()`. No shipped production path emits it
automatically, but if you receive it, reconnect and then resume when possible.
If a revocation closes your socket server-side, the close is non-resumable —
start over with a fresh credential and `IDENTIFY` after a backoff.

## Rate limits and frame bounds

| Limit | Scope | Behavior |
|-------|-------|----------|
| Handshake attempts: 120/minute per IP (configurable) | Pre-upgrade | Close `1013`. |
| Disallowed browser `Origin` | Pre-upgrade | Close `1008`. |
| Raw frame 256 KiB; decompressed 1 MiB | Per frame | Close `4019 MESSAGE_TOO_BIG` (resumable). |
| Unknown opcode | Per frame | Close `4001 UNKNOWN_OPCODE` (resumable). |
| Malformed JSON / object / opcode | Per frame | Close `4002 DECODE_ERROR` (resumable). |
| Live sockets per user: 5 | IDENTIFY / RESUME | Close `4008 RATE_LIMITED` (resumable). |
| All inbound frames: 1000 per 10 s | Per connection | Excess frames dropped, socket kept. |
| `IDENTIFY`/`RESUME`: 5 per 10 s | Per opcode, per connection | Excess frames dropped. |
| `HEARTBEAT`: 10 per 10 s | Per opcode, per connection | Excess frames dropped. |
| `PRESENCE_UPDATE`: 5; `TYPING_START`/`TYPING_STOP`: 10; `REQUEST_GUILD_MEMBERS`: 2; voice/fabric opcodes: 10–200 (all per 10 s) | Per opcode, per connection | Excess frames dropped. See `INBOUND_RATE_LIMITS` in `handlers/__init__.py`. |
| Outbound dispatch: 120 events per 60 s | Per connection | Excess frames are dropped and counted; the socket is not closed. |

Back off before reconnecting after `4008` instead of retrying in a tight loop.

## Close codes

The close code is the definitive signal for what to do next; the full table is
in [Close codes](close-codes.md). From `RESUMABLE_CLOSE_CODES` in
`opcodes.py`, the resumable set is `4000`, `4001`, `4002`, `4003`, `4005`,
`4007`, `4008`, `4009`, and `4019` (message too big). Everything else —
including `4004 AUTHENTICATION_FAILED`, `4013 INVALID_INTENTS`, `4014
DISALLOWED_INTENTS`, and the standard `1000`/`1001` — requires a new session.
Always record the close code and your last `s` before deciding whether to
[resume a session](connection.md#resume-a-session).

## Runnable examples

These use a session token supplied via `PLEXICHAT_TOKEN` and the URL from
`PLEXICHAT_WS_URL` (defaulting to `ws://localhost:8000/gateway`). If you use a
`wst.` ticket instead, mint a fresh one for every IDENTIFY and RESUME.

### Python (`websockets`)

```python
# pip install websockets
import asyncio
import json
import os

import websockets

URL = os.environ.get("PLEXICHAT_WS_URL", "ws://localhost:8000/gateway")
TOKEN = os.environ["PLEXICHAT_TOKEN"]
INTENTS = 3178237

async def main():
    seq = 0
    async with websockets.connect(URL) as ws:
        hello = json.loads(await ws.recv())
        assert hello["op"] == 10, hello
        interval = hello["d"]["heartbeat_interval"] / 1000

        await ws.send(json.dumps({
            "op": 2,
            "d": {
                "token": TOKEN,
                "intents": INTENTS,
                "properties": {"os": "python", "browser": "example", "device": "cli"},
            },
        }))

        ready = json.loads(await ws.recv())
        assert ready["op"] == 0 and ready["t"] == "READY", ready
        session_id = ready["d"]["session_id"]
        seq = ready["s"]
        print("READY:", ready["d"]["user"], "session:", session_id)

        async def heartbeat():
            while True:
                await asyncio.sleep(interval)
                await ws.send(json.dumps({"op": 1, "d": seq}))

        task = asyncio.create_task(heartbeat())
        try:
            async for raw in ws:
                frame = json.loads(raw)
                if isinstance(frame.get("d"), dict) and "s" in frame:
                    seq = max(seq, frame["s"])
                if frame["op"] == 0:
                    print(frame["t"], frame["d"])
                elif frame["op"] == 7:
                    print("reconnect requested")
                    break
                elif frame["op"] == 9:
                    print("invalid session; re-identify")
                    break
        finally:
            task.cancel()

asyncio.run(main())
```

To resume, open a new socket and replace the IDENTIFY block with:

```python
await ws.send(json.dumps({
    "op": 6,
    "d": {"token": TOKEN, "session_id": session_id, "seq": seq},
}))
first = json.loads(await ws.recv())
if first.get("op") == 9:          # INVALID_SESSION -> start a new session
    ...
else:
    assert first["t"] == "RESUMED"  # replayed events with s > seq follow
```

### Node.js (`ws`)

```js
// npm install ws
import WebSocket from "ws";

const url = process.env.PLEXICHAT_WS_URL || "ws://localhost:8000/gateway";
const token = process.env.PLEXICHAT_TOKEN;
const ws = new WebSocket(url);

let seq = 0;
let heartbeat;

ws.on("message", (raw) => {
  const frame = JSON.parse(raw.toString());
  if (frame.s != null) seq = Math.max(seq, frame.s);
  switch (frame.op) {
    case 10:
      ws.send(JSON.stringify({
        op: 2,
        d: {
          token,
          intents: 3178237,
          properties: { os: "node", browser: "example", device: "cli" },
        },
      }));
      heartbeat = setInterval(
        () => ws.send(JSON.stringify({ op: 1, d: seq })),
        frame.d.heartbeat_interval,
      );
      break;
    case 0:
      console.log(frame.t, frame.d);
      break;
    case 7:
      console.log("reconnect requested");
      break;
    case 9:
      console.log("invalid session; re-identify");
      clearInterval(heartbeat);
      break;
  }
});

ws.on("close", (code, reason) => console.log("closed", code, reason.toString()));
```

## Related pages

* [Gateway overview](index.md) — lifecycle and payload envelope.
* [Opcodes](opcodes.md) — opcode values and directions.
* [Events](events.md) — dispatch event catalog and replay behavior.
* [Intents](intents.md) — intent bits, defaults, and privileged intents.
* [Close codes](close-codes.md) — per-code meanings and next actions.
* [WebSocket gateway README](README.md) — directory index and source map.
