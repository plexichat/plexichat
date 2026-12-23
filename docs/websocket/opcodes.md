# Gateway opcodes

Every frame on the Plexichat gateway is a JSON object with an integer `op` field
and a `d` payload. The authoritative definition of every opcode is the
`GatewayOpcode` `IntEnum` in
[`src/api/websocket/opcodes.py`](../../src/api/websocket/opcodes.py). This page
documents that enum, the direction each opcode travels, and the rules the server
applies to inbound frames.

For the connection handshake and heartbeat loop, see [Connection](connection.md).
For the events carried by `DISPATCH`, see [Events](events.md) and
[Intents](intents.md). For close-code semantics, see [Close codes](close-codes.md).

## Wire format

```json
{ "op": 10, "d": { "heartbeat_interval": 45000 } }
```

* `op` is always an integer. It is validated by `coerce_opcode()` before any
  handler runs.
* `d` is the payload. It may be an object, a boolean, a scalar, or `null`.
* `DISPATCH` (`0`) frames additionally carry `s` (a monotonically increasing
  sequence number) and `t` (the event type name). The sequenced
  `RATCHET_UPDATE` frame (`50`) also carries `t` and `s`. Every other opcode
  carries neither.

A `DISPATCH` frame therefore looks like this:

```json
{ "op": 0, "s": 42, "t": "MESSAGE_CREATE", "d": { "id": "123456789012345678" } }
```

`GatewayDispatcher.dispatch_raw()` in
[`dispatcher.py`](../../src/api/websocket/dispatcher.py) builds these envelopes:
`DISPATCH` increments the per-connection sequence and adds `t`; every other
opcode is emitted as `{ "op": …, "d": … }`.

## Complete opcode reference

Values not listed below are undefined. The defined gaps are `5`, `14`–`19`,
`27`–`29`, `32`–`39`, `42`–`49`, `51`–`59`, and everything above `68`.

### Connection lifecycle

| Value | Name | Direction | Payload / purpose |
|-------|------|-----------|-------------------|
| `0` | `DISPATCH` | Server → client | Event frame: `t` names the event, `s` is the sequence, `d` is the event data. |
| `1` | `HEARTBEAT` | Client → server | Liveness ping. `d` may be the last received sequence or `null`. |
| `2` | `IDENTIFY` | Client → server | Start a session: `token`, `intents`, `properties`, `compress`. |
| `6` | `RESUME` | Client → server | Resume a session: `token`, `session_id`, `seq`. |
| `7` | `RECONNECT` | Server → client | Ask the client to reconnect and resume. `d` is `null`. |
| `8` | `REQUEST_GUILD_MEMBERS` | Client → server | Request member chunks: `guild_id`. |
| `9` | `INVALID_SESSION` | Server → client | `d` is a boolean: `false` means not resumable, `true` means retry with `RESUME`. |
| `10` | `HELLO` | Server → client | Sent on connect: `d.heartbeat_interval` in milliseconds. |
| `11` | `HEARTBEAT_ACK` | Server → client | Acknowledges a heartbeat. `d` is `null`. |

`IDENTIFY` defaults `intents` to the gateway's default intent set, `properties`
to `{}`, and `compress` to `false`. `RESUME` defaults `seq` to `0`. A failed
`RESUME` (bad token/session id, or an unresumable session) returns
`INVALID_SESSION` with `d: false`, as implemented in
[`handlers/connection.py`](../../src/api/websocket/handlers/connection.py).

### Presence and voice state

| Value | Name | Direction | Payload / purpose |
|-------|------|-----------|-------------------|
| `3` | `PRESENCE_UPDATE` | Client → server | Update the caller's presence (status, custom status, activities). |
| `4` | `VOICE_STATE_UPDATE` | Client → server | Update the caller's voice state (`channel_id`, mute/deafen flags). |

### Plexichat extension opcodes

These opcodes are accepted from clients but have no server-side consumer yet.
A client that sends one is **soft-rejected**: the frame is ignored and logged,
and the connection stays open (see `IGNORED_OPCODES` in
[`handlers/__init__.py`](../../src/api/websocket/handlers/__init__.py)).

| Value | Name | Purpose |
|-------|------|---------|
| `12` | `SERVER_STATUS` | Server status notification. |
| `13` | `VERSION_CHECK` | Client version check. |
| `30` | `INTERACTION_CREATE` | Application interaction create. |
| `31` | `INTERACTION_RESPONSE` | Application interaction response. |
| `50` | `RATCHET_UPDATE` | Channel encryption ratchet key update. |

### Voice signaling

| Value | Name | Payload / purpose |
|-------|------|-------------------|
| `20` | `VOICE_CONNECT` | Join voice: `channel_id`, `consented`. |
| `21` | `VOICE_DISCONNECT` | Leave voice: `channel_id`. |
| `22` | `VOICE_SDP_OFFER` | SDP offer: `sdp`, `channel_id`. |
| `23` | `VOICE_SDP_ANSWER` | SDP answer: `sdp`, `channel_id`. |
| `24` | `VOICE_ICE_CANDIDATE` | ICE candidate: `candidate`, `sdp_mid`, `sdp_mline_index`, `channel_id`. |
| `25` | `VOICE_SPEAKING` | Speaking indicator: `channel_id`, `speaking`, `volume`. |
| `26` | `VOICE_QUALITY` | Quality hint: `quality`, `channel_id`. |

These are handled in [`handlers/voice.py`](../../src/api/websocket/handlers/voice.py).
`VOICE_SPEAKING` is absent from the base `INBOUND_RATE_LIMITS` table, but
[`src/api/websocket/__init__.py`](../../src/api/websocket/__init__.py) registers
a generous 200/10 s flood guard for it at package init: each frame refreshes the
signaling idle clock and fans out to channel members, so the idle sweeper alone
does not bound it.

### Typing indicators

| Value | Name | Payload / purpose |
|-------|------|-------------------|
| `40` | `TYPING_START` | Start typing in `channel_id`. |
| `41` | `TYPING_STOP` | Stop typing in `channel_id`. |

Typing frames are handled in
[`handlers/presence.py`](../../src/api/websocket/handlers/presence.py).

### Real-time fabric: artifacts and PlexiSum

Artifacts are collaborative canvases (whiteboards, live code editors); PlexiSum
workbooks are collaborative spreadsheets. Both families use subscribe, mutate,
and sync frames.

| Value | Name | Direction | Payload / purpose |
|-------|------|-----------|-------------------|
| `60` | `ARTIFACT_SUBSCRIBE` | Client → server | Subscribe to an artifact: `artifact_id`, optional `base_seq`. |
| `61` | `ARTIFACT_UNSUBSCRIBE` | Client → server | Unsubscribe: `artifact_id`. |
| `62` | `ARTIFACT_OP` | Client → server | Apply an operation: `artifact_id`, `op`. |
| `63` | `ARTIFACT_SYNC` | Server → client | Snapshot plus replayed ops sent after a successful subscribe. |
| `64` | `SUM_SUBSCRIBE` | Client → server | Subscribe to a workbook: `workbook_id`. |
| `65` | `SUM_UNSUBSCRIBE` | Client → server | Unsubscribe from a workbook. |
| `66` | `SUM_OP` | Client → server | Apply a workbook operation: `op`, optional `base_revision`. |
| `67` | `SUM_SYNC` | Server → client | Workbook state sync. |
| `68` | `ARTIFACT_OP_REJECTED` | Server → client | A stale `ARTIFACT_OP` was refused; re-fetch and re-base. |

`ARTIFACT_SYNC` (`63`), `SUM_SYNC` (`67`), and `ARTIFACT_OP_REJECTED` (`68`) are
**server-push-only**. A client that echoes one of them back is soft-rejected, not
disconnected. A successful `ARTIFACT_SUBSCRIBE` causes the server to send an
`ARTIFACT_SYNC` frame containing the artifact snapshot and replayed operations;
`base_seq` tells the server which operations the client already applied.

## Client admission rules

The server applies these checks in order in
[`OpcodeHandler.handle()`](../../src/api/websocket/handlers/__init__.py):

1. **Type and range.** `coerce_opcode()` rejects booleans and strings (even
   numeric-looking ones), then bounds the integer to the defined opcode range.
   A value outside the range is rejected.
2. **Known opcode.** A value that is not in `KNOWN_OPCODES` closes the
   connection with `4001 UNKNOWN_OPCODE`, which is a **resumable** close code
   (see [Close codes](close-codes.md)).
3. **Allowlist.** `CLIENT_OPCODES` lists what a client may send.
   `SERVER_ONLY_OPCODES` is the complement within `KNOWN_OPCODES`. A value in
   neither set is a protocol violation and receives `4001`.
4. **Soft rejection.** Members of `IGNORED_OPCODES` — server-push-only frames
   and the extension opcodes above — are ignored and logged; the socket stays
   open.
5. **Authentication.** Opcodes in `MUTATING_OPCODES` (defined in
   [`boundaries.py`](../../src/api/websocket/boundaries.py)) change state or cause
   a fan-out and are rejected with `4003 NOT_AUTHENTICATED` until the connection
   is identified. `IDENTIFY`, `RESUME`, and `HEARTBEAT` are intentionally exempt.
6. **Inbound rate limits.** `INBOUND_RATE_LIMITS` enforces per-connection
   sliding windows. Over-budget frames are dropped without closing the socket.
   For example: `IDENTIFY` and `RESUME` 5/10 s, `PRESENCE_UPDATE` 5/10 s,
   `TYPING_START` 10/10 s, `REQUEST_GUILD_MEMBERS` 2/10 s, `HEARTBEAT` 10/10 s,
   `VOICE_CONNECT` 5/10 s, `VOICE_SDP_OFFER`/`ANSWER` 10/10 s,
   `VOICE_ICE_CANDIDATE` 50/10 s, `ARTIFACT_OP` 200/10 s, `SUM_OP` 100/10 s.

Resource-level authorization (who may edit a given artifact, join a given voice
channel, and so on) is enforced by the owning manager inside each handler; the
steps above only gate identity and volume.

## Typical lifecycle

1. Server sends `HELLO` (`10`) with `heartbeat_interval` (default `45000` ms,
   configurable through the session manager).
2. Client sends `IDENTIFY` (`2`) with a ticket token, intents, and properties.
   On success the server dispatches `READY` as a `DISPATCH` (`0`) frame.
3. Client sends `HEARTBEAT` (`1`) on the advertised interval; server replies
   `HEARTBEAT_ACK` (`11`). Missing two heartbeats closes the socket with
   `4009 SESSION_TIMED_OUT`.
4. After a disconnect, the client sends `RESUME` (`6`) with the token,
   `session_id`, and last `seq`. The server replays missed `DISPATCH` frames.
   If the session cannot be resumed it sends `INVALID_SESSION` (`9`) with
   `d: false`.
5. The server may proactively send `RECONNECT` (`7`) to request a resume.

## Handling stale artifact operations

An `edit` operation whose `rev` is older than the artifact's committed revision
is not persisted and not relayed. Instead the server sends `ARTIFACT_OP_REJECTED`
(`68`), echoing the rejected operation so the client can match it against its
own `client_id`:

```json
{
  "op": 68,
  "d": {
    "artifact_id": "123456789012345678",
    "reason": "stale revision",
    "current_rev": 5,
    "op": { "op_type": "edit", "rev": 3, "content": "hello", "client_id": "tab-1" }
  }
}
```

Treat this as "discard my optimistic edit and reload": re-subscribe with
`ARTIFACT_SUBSCRIBE` (`60`, optionally supplying `base_seq`) to obtain a fresh
`ARTIFACT_SYNC` snapshot, then re-apply the edit against the returned revision.
Operations that carry no numeric `rev` (strokes, cursors, transcription deltas)
and the equal-revision echo of your own just-committed write are never rejected.
The frame is built by `send_artifact_op_rejected()` in
[`artifacts.py`](../../src/api/websocket/artifacts.py).

## Client implementation checklist

* Validate `op` as a JSON integer before dispatching on it; never coerce a
  string or boolean.
* Use `GatewayOpcode` in
  [`opcodes.py`](../../src/api/websocket/opcodes.py) as the source of truth —
  do not hard-code a stale copy of this table.
* Treat `4001 UNKNOWN_OPCODE` as resumable; treat `4003 NOT_AUTHENTICATED` as a
  signal to identify before retrying.
* Ignore server-push-only opcodes if they arrive unexpectedly instead of
  closing the connection.
* Respect the inbound rate limits; queue or coalesce high-frequency state
  changes such as typing and voice quality.
* Expect snowflake IDs in `d` to be rendered as JSON strings.

## See also

* [Gateway overview](index.md)
* [Connection lifecycle](connection.md)
* [Events](events.md) and [Intents](intents.md)
* [Close codes](close-codes.md)
