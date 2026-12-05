# Gateway close codes

This page documents the WebSocket close codes the Plexichat gateway actually uses and how a client should react to each one. The authoritative definitions are `GatewayCloseCode`, `CLOSE_CODE_MESSAGES`, and `RESUMABLE_CLOSE_CODES` in [`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py). Handshake rejections use two extra standard codes declared in [`src/api/websocket/handshake.py`](../../src/api/websocket/handshake.py). The receive loop sends `get_close_message(code)` as the close reason; server-initiated mass closes may supply their own reason instead (for example `Session revoked` or `Server shutting down`).

## Quick rules

- A *resumable* close code only makes `RESUME` (`op: 6`) possible. The server still validates the session and can answer `INVALID_SESSION` (`op: 9`, `d: false`). See [Resumability in detail](#resumability-in-detail).
- Resumable codes: `4000`, `4001`, `4002`, `4003`, `4005`, `4007`, `4008`, `4009`, `4019`. Test any code at runtime with `is_resumable(code)`.
- Every other code means: discard the session and start a fresh one with `IDENTIFY` (`op: 2`).
- Handshake codes `1008` and `1013` arrive before the socket is accepted, so there is no gateway session to resume.

## Standard WebSocket codes

The enum defines `1000` and `1001`. The handshake validator additionally rejects a socket before upgrade with the two standard codes below; those constants live in `handshake.py`, not in `GatewayCloseCode`.

| Code | Constant | Meaning | Resumable |
|------|----------|---------|-----------|
| `1000` | `NORMAL_CLOSURE` | Clean, normal closure. | No |
| `1001` | `GOING_AWAY` | The endpoint is going away. | No |
| `1008` | `HANDSHAKE_REJECT_CLOSE_CODE` | Handshake rejected before upgrade: disallowed browser `Origin` or malformed handshake token. No session exists. | No |
| `1013` | `HANDSHAKE_THROTTLE_CLOSE_CODE` | Per-client-IP handshake flood limit exceeded; try again later. No session exists. | No |

## Application close codes (4xxx)

Enum values and reason strings are generated from the committed source. `4006` and `4018` are not defined; do not rely on them. Codes described as *protocol compatibility* are in the enum but have no emitting handler in the current gateway.

| Code | Enum name | Reason (`get_close_message`) | Resumable | Meaning and next step |
|------|-----------|------------------------------|-----------|-----------------------|
| `4000` | `UNKNOWN_ERROR` | Unknown error | Yes | Unexpected internal or handler failure. Resume with `RESUME` (`op: 6`); if the session is no longer valid, re-identify. |
| `4001` | `UNKNOWN_OPCODE` | Unknown opcode | Yes | Unrecognised or client-forbidden opcode. Send only [client opcodes](opcodes.md), then resume. Echoes of server-push and unrouted opcodes are soft-rejected (ignored, not closed). |
| `4002` | `DECODE_ERROR` | Decode error | Yes | The frame was not a bounded JSON object: malformed JSON, a non-object frame, a missing `op`, an invalid structure, or invalid identify properties. Fix the frame format, then resume. |
| `4003` | `NOT_AUTHENTICATED` | Not authenticated | Yes | A state-mutating opcode arrived before `IDENTIFY`. Authenticate, then resume. |
| `4004` | `AUTHENTICATION_FAILED` | Authentication failed | No | The ticket/token was rejected, or the server revoked the session. Do **not** resume. Get a fresh token and send `IDENTIFY` (`op: 2`). |
| `4005` | `ALREADY_AUTHENTICATED` | Already authenticated | Yes | `IDENTIFY` arrived while the connection was already `READY`. Resume the existing session instead of re-identifying. |
| `4007` | `INVALID_SEQ` | Invalid sequence | Yes | Invalid resume sequence. Defined and marked resumable, but current RESUME handling rejects a bad `seq` with `INVALID_SESSION` (`op: 9`, `d: false`) instead of closing with this code. |
| `4008` | `RATE_LIMITED` | Rate limited | Yes | Gateway rate limiting, or the per-user connection cap was hit at `IDENTIFY`. Back off before reconnecting; do not tight-loop. The code is resumable, but the session must still pass validation. |
| `4009` | `SESSION_TIMED_OUT` | Session timed out | Yes | The heartbeat monitor closed the socket after two missed heartbeat intervals. Resume while the session is still valid; otherwise re-identify. |
| `4010` | `INVALID_SHARD` | Invalid shard | No | Invalid sharding configuration. Defined for protocol compatibility; no current gateway handler emits it. Not resumable. |
| `4011` | `SHARDING_REQUIRED` | Sharding required | No | The server requires sharding for this workload. Defined for protocol compatibility; no current gateway handler emits it. Not resumable. |
| `4012` | `INVALID_API_VERSION` | Invalid API version | No | Unsupported API or gateway version. Defined for protocol compatibility; no current gateway handler emits it. Not resumable. |
| `4013` | `INVALID_INTENTS` | Invalid intents | No | `IDENTIFY` sent an `intents` value rejected by `validate_intents()`. Fix the bitmask ([Intents](intents.md)), then re-identify. |
| `4014` | `DISALLOWED_INTENTS` | Disallowed intents | No | `IDENTIFY` requested privileged intents without approval. Remove the privileged bits ([Intents](intents.md)) or obtain approval, then re-identify. |
| `4015` | `VERSION_OUTDATED` | Client version outdated | No | Client version outdated. Defined for protocol compatibility; no current gateway handler emits it. Not resumable. |
| `4016` | `SERVER_MAINTENANCE` | Server entering maintenance | No | Server entering maintenance. Defined for protocol compatibility; no current gateway handler emits it. Not resumable. |
| `4017` | `SERVER_SHUTDOWN` | Server shutting down | No | Server shutting down. `close_all_connections()` uses this code by default after notifying clients with `SERVER_STATUS`. Reconnect when the server is available again. |
| `4019` | `MESSAGE_TOO_BIG` | Message exceeds the maximum allowed size | Yes | An inbound frame exceeded the byte ceiling (or decompression limit) before parsing. Shrink the frame and resume; this code is resumable. |

`get_close_message(code)` returns `"Unknown close code"` for any integer outside the enum. The gateway's `_close_connection()` helper uses that string as the close reason.

## Resumability in detail

`is_resumable(code)` in [`opcodes.py`](../../src/api/websocket/opcodes.py) is a set membership test. It is derived from the committed enum as:

```python
RESUMABLE_CLOSE_CODES = {
    4000, 4001, 4002, 4003, 4005, 4007,
    4008, 4009, 4019,
}
```

That is only the first gate. [`SessionManager`](../../src/api/websocket/session.py) also requires all of the following for a RESUME to succeed:

- the session id exists locally or in the shared store and belongs to the authenticating user;
- its persisted creation time is valid: no more than `MAX_SESSION_LIFETIME_MS` (7 days) old and not implausibly future-dated;
- its last activity is within `session_timeout_ms` (default `60000` ms);
- the per-user connection cap still allows the new socket.

On a successful RESUME the session sequence is never moved backwards, buffered events with an `s` greater than the client's `seq` are replayed, and privileged intent bits are stripped from the restored mask with replay frames re-checked against it. If any gate fails, `handle_resume()` returns `INVALID_SESSION` (`op: 9`) with `d: false`. A successful resume returns `DISPATCH` (`op: 0`) with `t: RESUMED`. See [Connection](connection.md) and [Opcodes](opcodes.md).

## Handling a close

1. Record the close code, reason string, the last `s` you received, and your `session_id` from `READY`.
2. If the code is in the resumable set, send `RESUME` (`op: 6`) with `token`, `session_id`, and `seq`. See [Resume a session](connection.md#resume-a-session).
3. Otherwise, discard the session and send a fresh `IDENTIFY` (`op: 2`).
4. If the server replies with `INVALID_SESSION` (`op: 9`) and `d: false`, the session is gone: re-identify with a fresh token.
5. Back off on `4008` and on handshake code `1013`; do not reconnect in a tight loop. Inbound frames that merely exceed the admission budget are dropped without a close code, so also tolerate missing events.

## Related pages

- [WebSocket gateway](README.md) — index of gateway pages
- [Connection](connection.md) — handshake, `IDENTIFY`, heartbeats, and resume flow
- [Opcodes](opcodes.md) — opcode values, including `RESUME`, `INVALID_SESSION`, and `DISPATCH`
- [Intents](intents.md) — intent bitmask rules behind `4013` and `4014`
- [Events](events.md) — `DISPATCH` event types and sequence numbers
- [Rate limits](../rate-limits.md) — backoff guidance for throttling
- [`opcodes.py`](../../src/api/websocket/opcodes.py), [`session.py`](../../src/api/websocket/session.py), [`handshake.py`](../../src/api/websocket/handshake.py), [`frames.py`](../../src/api/websocket/frames.py), [`gateway.py`](../../src/api/websocket/gateway.py), [connection handler](../../src/api/websocket/handlers/connection.py), [opcode handler](../../src/api/websocket/handlers/__init__.py), and [`dispatcher.py`](../../src/api/websocket/dispatcher.py) — authoritative source

