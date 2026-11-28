# WebSocket gateway

The Plexichat gateway is a WebSocket endpoint that streams real-time
application events to connected clients and accepts client signaling frames:
heartbeats, identification, presence and voice-state updates, typing, and the
collaborative artifact and workbook ("fabric") operations. The endpoint is
mounted at `/gateway` and implemented in `src/api/websocket/gateway.py`.

Protocol values are defined in code, not on this page. The authoritative
sources are:

* `src/api/websocket/opcodes.py` — opcode numbers, close codes, and the
  resumable set (`GatewayOpcode`, `GatewayCloseCode`, `RESUMABLE_CLOSE_CODES`).
* `src/core/events/types.py` — event names (`EventType`) and intent bits
  (`GatewayIntent`).
* `src/api/websocket/dispatcher.py` — the wire envelope and sequence numbers.
* `src/api/websocket/intents.py` and `src/core/events/router.py` — intent
  filtering.
* `src/core/events/manager.py`, `src/core/events/dedupe.py`, and
  `src/api/websocket/__init__.py` — cross-worker fan-out over Valkey pub/sub.

## Documentation map

| Page | What it covers |
|------|----------------|
| [Gateway overview](index.md) | Gateway URL, session lifecycle, payload envelope, and the opcode families at a glance. |
| [Connection](connection.md) | Connect, receive `HELLO` (`op: 10`), send `IDENTIFY` (`op: 2`), heartbeat, `RESUME` (`op: 6`), and handle reconnects. |
| [Opcodes](opcodes.md) | Every opcode value, its direction and purpose — lifecycle, status, voice, interactions, typing, ratchet, and fabric. |
| [Intents](intents.md) | The per-connection intent bitmask: values, default and privileged sets, gating rules, and `IDENTIFY` validation. |
| [Events](events.md) | `DISPATCH` (`op: 0`) event types, payloads, delivery rules, sequencing/replay, and cross-worker behavior. |
| [Close codes](close-codes.md) | Standard and application close codes, which are resumable, and the recommended action for each. |

## Protocol at a glance

Every frame is a JSON object with an opcode (`op`) and data (`d`). Sequenced
frames also carry a per-connection sequence number (`s`), and dispatch frames
carry an event name (`t`). The server opens with `HELLO` (`op: 10`), whose
`heartbeat_interval` is in milliseconds; clients answer with `HEARTBEAT`
(`op: 1`) and receive `HEARTBEAT_ACK` (`op: 11`). Application state arrives as
`DISPATCH` frames, while clients signal with opcodes such as `PRESENCE_UPDATE`,
`VOICE_STATE_UPDATE`, `TYPING_START`, and the artifact/workbook fabric frames.
See the [overview](index.md), [connection](connection.md), and
[opcodes](opcodes.md) pages for the full flow and values.

Intents are a per-connection **delivery filter**, not authorization: the mask
sent in `IDENTIFY` decides which event families reach a socket, but token
verification and per-event access checks still apply. See
[intents](intents.md) and [events](events.md).

A dropped connection may be resumable. Check the close code, reconnect, and
send `RESUME` with the last sequence number and session id; otherwise begin a
fresh session with `IDENTIFY`. See [close codes](close-codes.md) and
[connection](connection.md).

## Where to start

* Building a client: [overview](index.md) → [connection](connection.md) → [opcodes](opcodes.md).
* Choosing which events to receive: [intents](intents.md) → [events](events.md).
* Handling drops and errors: [close codes](close-codes.md) → [connection](connection.md).
