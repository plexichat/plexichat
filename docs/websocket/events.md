# Gateway events

The gateway pushes application state as **dispatch frames** (`op: 0`). A dispatch
frame names its event in `t` and carries the event body in `d`. This page is the
client-facing catalog of those events, their payload shape, and the rules that
decide which ones you receive.

Source of truth:

* Event names: `EventType` in `src/core/events/types.py`.
* Intent requirements: `EVENT_INTENT_MAP`, `DM_EVENT_INTENT_MAP`,
  `GUILD_MESSAGE_EVENTS`, and `filter_by_intents()` in `src/core/events/router.py`,
  plus the extra gates in `src/api/websocket/intents.py`.
* Payload fields: the builders in `src/core/events/payloads.py` and the emitters
  in `src/core/events/gateway_emit.py`.
* Wire envelope and sequencing: `src/api/websocket/dispatcher.py`.
* Cross-worker fan-out: `src/core/events/manager.py`, `src/core/events/dedupe.py`,
  and the receiver in `src/api/websocket/__init__.py`.
* Opcode numbers: `GatewayOpcode` in `src/api/websocket/opcodes.py`.

## Dispatch envelope

A dispatch frame has four keys:

```json
{"op": 0, "t": "MESSAGE_CREATE", "s": 42, "d": {}}
```

| Field | Type | Meaning |
|-------|------|---------|
| `op` | integer | `0` (`DISPATCH`) for every event on this page. |
| `t` | string | The `EventType` value, for example `MESSAGE_CREATE`. |
| `s` | integer | Per-connection sequence number. Save the highest one you have seen. |
| `d` | object | Event payload. Fields depend on `t`. |

Details that matter in practice:

* `s` is produced by `Connection.increment_sequence()` and increases on every
  sequenced frame for that connection. It is **per connection**, not global, and
  it is omitted from non-dispatch frames such as `HELLO` (`op: 10`) and
  `HEARTBEAT_ACK` (`op: 11`).
* Every snowflake ID that crosses the wire is a decimal **string**, including
  IDs nested inside `d`. The dispatcher stringifies them before sending, so
  parse IDs as strings even if a builder started with integers.
* Branch on `t`, then parse `d` for that event. Unknown `t` values should be
  ignored, not treated as a fatal error; new event names can be added without
  changing the envelope.
* The events below are intentionally metadata-shaped where privacy requires it.
  For example `POLL_UPDATE` carries identifiers and an `action` but no vote
  counts: results are per-viewer, so re-fetch `GET /polls/{id}/results` with
  your own credentials.

### Events are not the same thing as opcodes

Some names occur in both worlds and need different handling:

* `RATCHET_UPDATE` is dispatched as **opcode `50`**, not `0`. It still carries
  `t`, `s`, and `d`, and it is recorded in the replay buffer just like a
  dispatch frame (see [Ratchet](#ratchet)).
* The artifact and PlexiSum live-operation traffic uses signaling opcodes
  `60`–`68` (`ARTIFACT_SUBSCRIBE`, `ARTIFACT_UNSUBSCRIBE`, `ARTIFACT_OP`,
  `ARTIFACT_SYNC`, `SUM_SUBSCRIBE`, `SUM_UNSUBSCRIBE`, `SUM_OP`, `SUM_SYNC`,
  `ARTIFACT_OP_REJECTED`). Those are client/server frames, not `t` values on
  `op: 0`. See [Gateway opcodes](opcodes.md).
* `INTERACTION_CREATE` is both an event name and opcode `30`. The dispatch event
  is `t: "INTERACTION_CREATE"` on `op: 0`; opcode `31` is your
  `INTERACTION_RESPONSE`.

## Event catalog

The **Required intent** column describes the live intent gate:

* `Guild X / DM Y` means guild-scoped events need the first intent and
  DM-scoped events need the second. The router classifies an event as DM when
  its `server_id` is unset and its `channel_id` is set.
* `None` means the router tables do not require an intent for the event; the
  event still goes through audience resolution and per-socket authorization.
* "Privileged" intents are always refused at `IDENTIFY` with `4014`; the gateway has no approval path.

### Session and errors

| Event | Description | Key fields in `d` | Required intent |
|-------|-------------|-------------------|-----------------|
| `READY` | Sent after `IDENTIFY` succeeds. | `v` (`10`), `user`, `guilds`, `session_id`, `resume_gateway_url`, `application` | None |
| `RESUMED` | Sent after `RESUME` succeeds; the gateway then replays frames after your `seq`. | `{}` (empty) | None |
| `ERROR` | Server-to-client error frame for a specific request that could not be fulfilled. | `code`, optional `message`, optional `guild_id` | None |

`ERROR` codes are stable machine identifiers. Two codes are emitted by the
guild-members handler: `guild_members_denied` (the request was denied; no
existence detail is leaked) and `internal_error` (with a short `message`).
An `ERROR` has a sequence number like any other dispatch frame.

### Messages

| Event | Description | Required intent |
|-------|-------------|-----------------|
| `MESSAGE_CREATE` | A new message was created. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |
| `MESSAGE_UPDATE` | A message was edited; `d` includes `edited_timestamp` and optional `content`/`author`. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |
| `MESSAGE_DELETE` | A single message was deleted. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |
| `MESSAGE_DELETE_BULK` | Several messages were removed from one channel. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |
| `MESSAGE_ACK` | A read receipt for a channel conversation. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |
| `MESSAGE_BOOKMARK_ADD` | The current user bookmarked a message. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |
| `MESSAGE_BOOKMARK_REMOVE` | The current user removed a message bookmark. | `GUILD_MESSAGES` / `DIRECT_MESSAGES` |

Canonical scope is `server_id`; `guild_id` is kept as a legacy alias on the
message-family payloads. `MESSAGE_ACK`, `MESSAGE_BOOKMARK_ADD`, and
`MESSAGE_BOOKMARK_REMOVE` are absent from the router tables and are gated
explicitly in `src/api/websocket/intents.py`: a DM-scoped instance requires
`DIRECT_MESSAGES`, otherwise it requires `GUILD_MESSAGES`. The bookmark events
also embed `message_content`; that field is blanked unless the viewer holds
`MESSAGE_CONTENT` (`1<<15`), see [Message content](#message-content).

### Reactions and polls

| Event | Description | Required intent |
|-------|-------------|-----------------|
| `MESSAGE_REACTION_ADD` | A user added a reaction. | `GUILD_MESSAGE_REACTIONS` / `DIRECT_MESSAGE_REACTIONS` |
| `MESSAGE_REACTION_REMOVE` | A user removed a reaction. | `GUILD_MESSAGE_REACTIONS` / `DIRECT_MESSAGE_REACTIONS` |
| `MESSAGE_REACTION_REMOVE_ALL` | All reactions on a message were cleared. | `GUILD_MESSAGE_REACTIONS` / `DIRECT_MESSAGE_REACTIONS` |
| `MESSAGE_REACTION_REMOVE_EMOJI` | All reactions of one emoji were removed by a moderator. | `GUILD_MESSAGE_REACTIONS` / `DIRECT_MESSAGE_REACTIONS` |
| `POLL_UPDATE` | A poll changed (vote, change, remove, or close). | `GUILD_MESSAGES` (guild table) / `DIRECT_MESSAGES` (DM table); see note below |

The guild table maps `POLL_UPDATE` to `GUILD_MESSAGES`, but the current emitter
(`emit_poll_update` in `src/core/events/gateway_emit.py`) stamps a `channel_id`
and no `server_id`. The router therefore classifies emitted poll updates as
DM-scoped and gates them with `DIRECT_MESSAGES`. Request `DIRECT_MESSAGES` if
your client needs poll updates today.

### Presence, typing, user, and security

| Event | Description | Required intent |
|-------|-------------|-----------------|
| `PRESENCE_UPDATE` | A user's status or activities changed. | `GUILD_PRESENCES` (privileged) |
| `TYPING_START` | A user started typing in a channel. | `GUILD_MESSAGE_TYPING` / `DIRECT_MESSAGE_TYPING` |
| `TYPING_STOP` | A user stopped typing. | `GUILD_MESSAGE_TYPING` / `DIRECT_MESSAGE_TYPING` |
| `USER_UPDATE` | A user's profile changed (for example avatar or username). | None |
| `SECURITY_LOGOUT` | One of your sessions was invalidated; re-authenticate. | None |
| `SECURITY_ALERT` | An account security event occurred, such as a session revocation, password change, 2FA disable, or account lock. | None |

`SECURITY_ALERT` carries `user_id`, `action`, and `detail`. When a revocation
is involved, `detail.session_ids` names the affected sessions and
`detail.revoke` marks the frame as authoritative. See
[Revocation across workers](#revocation-across-workers).

### Channels, guilds, and membership

| Event | Description | Required intent |
|-------|-------------|-----------------|
| `CHANNEL_CREATE` / `CHANNEL_UPDATE` / `CHANNEL_DELETE` | Channel lifecycle. | `GUILDS` |
| `CHANNEL_PINS_UPDATE` | A channel's pinned-message set changed. | `GUILDS` |
| `GUILD_CREATE` / `GUILD_UPDATE` / `GUILD_DELETE` | Guild lifecycle. | `GUILDS` |
| `GUILD_BAN_ADD` / `GUILD_BAN_REMOVE` | A user was banned or unbanned. | `GUILD_BANS` |
| `GUILD_EMOJIS_UPDATE` / `GUILD_STICKERS_UPDATE` | Custom emoji or sticker sets changed. | `GUILD_EMOJIS` |
| `GUILD_ROLE_CREATE` / `GUILD_ROLE_UPDATE` / `GUILD_ROLE_DELETE` | Role lifecycle. | `GUILDS` |
| `GUILD_MEMBER_ADD` / `GUILD_MEMBER_REMOVE` / `GUILD_MEMBER_UPDATE` | Guild membership changes. | `GUILD_MEMBERS` (privileged) |
| `GUILD_MEMBERS_CHUNK` | Reply to `REQUEST_GUILD_MEMBERS` (`op: 8`). | `GUILD_MEMBERS` (privileged) |
| `WORKBOOK_UPDATE` | A PlexiSum workbook mutation. | `SUMS` |

`GUILD_MEMBERS_CHUNK` carries `guild_id`, `members`, `chunk_index`,
`chunk_count`, and `not_found`. The guild handler pages members in chunks of
100 and caps a request at 50 pages; a denial produces an `ERROR` frame rather
than a chunk.

`WORKBOOK_UPDATE` payloads always restate `workbook_id`, numeric `revision`,
and `actor_id` from the emitter's arguments; any extra keys are opaque event
data (for example mention targets on comments).

### Voice, webhooks, invites, threads, relationships, interactions, notifications

| Event | Description | Required intent |
|-------|-------------|-----------------|
| `VOICE_STATE_UPDATE` | A user's voice state changed (channel, mute, deaf). | `GUILD_VOICE_STATES` |
| `VOICE_SERVER_UPDATE` | Voice server routing information changed. | None (declared in `EventType`; not in the router intent tables) |
| `WEBHOOKS_UPDATE` | Webhooks for a guild or channel changed. | `GUILD_WEBHOOKS` |
| `INVITE_CREATE` / `INVITE_DELETE` | Invite lifecycle. | `GUILD_INVITES` |
| `THREAD_CREATE` / `THREAD_UPDATE` / `THREAD_DELETE` | Thread lifecycle. | `GUILDS` |
| `THREAD_MEMBER_UPDATE` | Thread membership changed. | None (declared in `EventType`; not in the router intent tables) |
| `RELATIONSHIP_ADD` / `RELATIONSHIP_REMOVE` | A relationship was added or removed. | None |
| `INTERACTION_CREATE` | An application interaction was created; respond with `INTERACTION_RESPONSE` (`op: 31`). | None |
| `NOTIFICATION_CREATE` / `NOTIFICATION_UPDATE` / `NOTIFICATION_DELETE` | Notification lifecycle. | None |

`NOTIFICATION_CREATE` may carry the mentioned message's body in `content` or
`content_preview`. Those fields are blanked unless the viewer holds
`MESSAGE_CONTENT`; the rest of the frame still arrives. Events marked
"declared in `EventType`" are part of the published enum but have no emitter in
the current backend source; do not rely on receiving them.

### Ratchet

| Event | Description | Frame opcode | Required intent |
|-------|-------------|--------------|-----------------|
| `RATCHET_UPDATE` | The encryption ratchet for a conversation advanced (rotation, split, or re-anchor). Invalidate cached interval keys before the next message. | `50` (not `0`) | None |

`broadcast_ratchet_update()` in `src/api/websocket/dispatcher.py` sends this
frame to the conversation's authoritative participant set, intersects any
caller-supplied connections with that set, and drops the event when
participants cannot be resolved. Its `d` contains `conversation_id` plus
`reason`, and optionally `new_interval_id`, `at_message_id`, and `at`.

### Artifacts and workbooks

These event types are declared in `EventType` and gated by the fabric intents.
The live collaborative operation relay itself is carried by opcodes `60`–`68`
on [Gateway opcodes](opcodes.md), not by these dispatch events.

| Event | Description | Required intent |
|-------|-------------|-----------------|
| `ARTIFACT_CREATE` | A collaborative artifact was created. | `ARTIFACTS` |
| `ARTIFACT_UPDATE` | Artifact metadata changed. | `ARTIFACTS` |
| `ARTIFACT_DELETE` | An artifact was deleted. | `ARTIFACTS` |
| `ARTIFACT_OP` | Incremental artifact operation (declared and intent-mapped; the live relay is opcode `62`). | `ARTIFACTS` |
| `WORKBOOK_UPDATE` | A PlexiSum workbook mutated. | `SUMS` |
| `SUM_OPERATION` | Incremental workbook operation (declared and intent-mapped; the live relay is opcode `66`). | `SUMS` |
| `SUM_PRESENCE` | Workbook collaborator presence, such as cursor position or selection (declared and intent-mapped). | `SUMS` |

Artifact lifecycle events carry `artifact_id`, `artifact_type`, `status`, and
`title`, and are scoped to the artifact's conversation participants.
`ARTIFACT_OP`, `SUM_OPERATION`, and `SUM_PRESENCE` have no emitter in the
current backend source; treat opcode frames as the authoritative live channel.

## Payload examples

All values below are JSON as sent on the wire; IDs are strings.

`MESSAGE_CREATE` from `create_message_create()`:

```json
{
  "op": 0,
  "t": "MESSAGE_CREATE",
  "s": 42,
  "d": {
    "id": "123456789012345678",
    "channel_id": "123456789012345679",
    "author": {"id": "123456789012345670", "username": "ada"},
    "content": "hello",
    "timestamp": 1730000000000,
    "edited_timestamp": null,
    "tts": false,
    "mention_everyone": false,
    "mentions": [],
    "mention_roles": [],
    "attachments": [],
    "embeds": [],
    "pinned": false,
    "type": 0,
    "server_id": "123456789012345677",
    "guild_id": "123456789012345677"
  }
}
```

`READY` from the identify handler:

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
    "guilds": [{"id": "123456789012345677", "name": "Plexichat", "unavailable": false}],
    "session_id": "abc123",
    "resume_gateway_url": "wss://gateway.example.com",
    "application": {"id": "123456789012345670", "flags": 0}
  }
}
```

A denied `REQUEST_GUILD_MEMBERS` produces an `ERROR` frame:

```json
{"op": 0, "t": "ERROR", "s": 43, "d": {"code": "guild_members_denied", "guild_id": "123456789012345677"}}
```

A bulk delete and a poll update (note the dual `server_id`/`guild_id` keys and
the identifier-only poll body):

```json
{"op": 0, "t": "MESSAGE_DELETE_BULK", "s": 44, "d": {"channel_id": "123456789012345679", "message_ids": ["123456789012345680", "123456789012345681"], "server_id": "123456789012345677", "guild_id": "123456789012345677"}}
```
```json
{"op": 0, "t": "POLL_UPDATE", "s": 45, "d": {"poll_id": "99", "message_id": "123456789012345680", "channel_id": "123456789012345679", "action": "vote", "actor_id": "123456789012345670", "is_ended": false}}
```

A security alert that revokes two sessions:

```json
{"op": 0, "t": "SECURITY_ALERT", "s": 46, "d": {"user_id": "123456789012345670", "action": "password_change", "detail": {"revoke": true, "session_ids": ["11", "12"]}}}
```

A ratchet rotation is a sequenced opcode-50 frame:

```json
{"op": 50, "t": "RATCHET_UPDATE", "s": 47, "d": {"conversation_id": "123456789012345679", "reason": "rotation", "new_interval_id": "7", "at_message_id": "123456789012345680", "at": 1730000000000}}
```

A minimal client loop (Python with the `websockets` package):

```python
import asyncio
import json
from pathlib import Path
import websockets

SEQ = Path("gateway-seq.txt")


def handle(t, d):
    if t == "MESSAGE_CREATE":
        print(d["channel_id"], d.get("content"))
    elif t == "ERROR":
        print("gateway error:", d.get("code"), d.get("message"))
    # Ignore event names your client does not understand.


async def heartbeat(ws, interval_seconds, seq):
    while True:
        await asyncio.sleep(interval_seconds)
        await ws.send(json.dumps({"op": 1, "d": seq}))


async def main(token, url):
    seq = int(SEQ.read_text()) if SEQ.exists() else None
    async with websockets.connect(url) as ws:
        await ws.send(json.dumps({
            "op": 2,
            "d": {"token": token, "intents": 3178237},  # default_intents()
        }))
        task = None
        async for raw in ws:
            frame = json.loads(raw)
            op = frame.get("op")
            if op == 10:                       # HELLO
                interval = frame["d"]["heartbeat_interval"] / 1000
                task = asyncio.create_task(heartbeat(ws, interval, seq))
            elif op == 0:                      # DISPATCH
                t, s, d = frame.get("t"), frame.get("s"), frame.get("d", {})
                if s is not None:
                    seq = s
                    SEQ.write_text(str(s))     # persist for RESUME
                handle(t, d)
            elif op == 7:                      # RECONNECT
                break
        if task is not None:
            task.cancel()


# asyncio.run(main("SESSION_OR_BOT_TOKEN", "wss://gateway.example.com"))
```

## How delivery works

### Intents

You declare the event families you want with the `intents` bitmask in
`IDENTIFY` (`op: 2`). The bitmask, defaults, and privileged set are described in
[Gateway intents](intents.md); the per-event table above reflects
`src/core/events/router.py`.

* An event whose scope has no required intent (`None` above) passes the intent
  filter but still goes through audience resolution and authorization.
* For guild/DM message events, use `GUILD_MESSAGES` (`1<<9`) and
  `DIRECT_MESSAGES` (`1<<12`). The same split applies to reactions, typing, and
  the special-cased message acknowledgment/bookmark events.
* Invalid masks (non-integers, negatives, booleans, values above
  `all_intents()`, or unknown bits) fail closed: `validate_intents()` rejects
  them at session creation and `filter_event_by_intents()` rejects them again at
  dispatch time.
* Decisions are memoized by `(event type, scope class, mask)` in a bounded
  cache; changing only the scope (guild vs DM) never reuses a stale verdict.

### Message content

`MESSAGE_CONTENT` (`1<<15`) is a privileged intent. In this codebase it is
enforced as a **per-frame field gate**: `Connection.send_json()` blanks
`message_content` on `MESSAGE_BOOKMARK_ADD`/`MESSAGE_BOOKMARK_REMOVE` and
`content`/`content_preview` on `NOTIFICATION_CREATE` when the viewer does not
hold the appropriate content intent (guild events use `MESSAGE_CONTENT`; DM
events use `DIRECT_MESSAGES`). The frame itself still arrives because its base
message intent authorized it.

### Audience and live authorization

Intent filtering is only one gate. Before sending, the dispatcher also:

* resolves the audience (router recipient list, or an explicit `user_ids`
  audience from channel-scoped emitters such as typing, read receipts,
  reactions, polls, and pins);
* re-checks the viewer's current access to the event's channel/DM scope on
  every live event, so a viewer removed from a channel stops receiving its
  private events;
* applies a per-connection outbound rate budget (default 120 events/minute);
  drops beyond the budget are counted and logged, not silently discarded.

## Sequence numbers, replay, ordering, and de-duplication

**Sequence and replay.** Each connection has its own monotonically increasing
`s`. Dispatcher frames are recorded in the session's replay buffer together
with an authorization scope derived from the event (or from its `channel_id`,
`conversation_id`, `server_id`, or `guild_id` when the producer omitted routing
fields). After `RESUMED`, the gateway calls `replay_events()` for frames newer
than your `seq`, re-checking the viewer's current membership before replaying
each private frame. The private scope marker is removed before the frame is
written to the socket.

**Cross-worker envelope.** When Valkey is available, `EventManager` publishes
each event to sibling workers *after* local fan-out. The published envelope is:

| Field | Meaning |
|-------|---------|
| `id` | `"<worker-id>:<uuid4>"`, globally unique per publication. |
| `ts` | Event creation time (milliseconds since epoch), used as the ordering version. |
| `t` | Event type string, for example `MESSAGE_CREATE`. |
| `d` | Wire payload, bounded in size for the shared bus. |
| `u` | Recipient user IDs (integers) resolved by the publishing worker. |
| `sw` | Source worker ID, so a worker can skip its own echo. |
| `scope` | `[server_id, channel_id]`, the authoritative routing scope for the intent gate. |

The receiver parses envelopes with a bounded decoder, skips frames tagged with
its own `sw` (except the pre-identity `"unknown"` tag), and reconstructs the
event with the explicit `scope`. A present but malformed `scope` is dropped
rather than re-inferred from attacker-influenced `d`. Legacy envelopes without
`scope` still fall back to scope fields inside `d`.

**De-duplication.** Pub/sub is at-most-once, but a worker can still see its own
echo (especially in the pre-identity window) or a re-delivery after a sibling
reconnects. The publisher records `id` before publishing; the receiver checks
it with a bounded, TTL-expiring registry (default 4096 entries / 300 seconds).
A second sighting is dropped. Envelopes without an `id` opt out of dedupe for
mixed-version compatibility.

**Ordering.** The publisher stamps `ts`; the receiver drops a delayed delivery
whose version predates the newest delivery for the same resource. The resource
key is built from the first present field among `artifact_id`, `workbook_id`,
`message_id`, `id`, `conversation_id`, `channel_id`, `server_id`, `user_id`;
the event type is deliberately *not* part of the key, so a delayed delete
is compared against a newer create for the same resource. `SECURITY_LOGOUT` and
`SECURITY_ALERT` are exempt: a stale revocation is harmless, while a dropped
one would leave a revoked socket open. Envelopes with a missing, boolean,
negative, or out-of-range `ts` keep legacy mixed-version behavior.

## Revocation across workers

A `SECURITY_LOGOUT` frame, or a `SECURITY_ALERT` whose `action` is
`session_revoked`, `password_change`, `account_locked`, or
`two_factor_disabled` (or whose `detail.revoke` is `true`), is more than a
client hint. Every worker that receives it closes its own matching gateway
sockets **server-side**, so an already-open socket on a sibling worker does not
remain authenticated merely because the client has not yet acted. The closure
is bound to `detail.session_ids` when present: a still-valid sibling session
stays open, and a replayed event cannot close a socket created under a newer
session. With no session IDs, all of the user's sockets on that worker are
closed. The signal can only arrive from the trusted worker event bus, never
from a gateway client. Re-authentication is independently blocked on every
worker because revocation deletes persisted sessions and invalidates the
shared token cache. Clients should still disconnect promptly on these events.

## Client checklist

1. Connect and handle `HELLO` (`op: 10`); send `IDENTIFY` (`op: 2`) with a valid
   `intents` mask.
2. Persist the highest `s` you receive and send it in `RESUME` (`op: 6`) with
   your `session_id` and token after a reconnect.
3. Branch on `t`; treat `d` as the schema for that event and all IDs as strings.
4. Ignore unknown `t` values and ignore events you did not request: absence is
   normal intent/authorization filtering, not an error.
5. Re-fetch authoritative REST state when an event gives you only identifiers
   (for example poll results or a stale artifact revision).
6. On `ERROR`, inspect `code` rather than guessing from silence; on
   `SECURITY_LOGOUT`/`SECURITY_ALERT`, drop the session and re-authenticate.
7. Use `opcodes.md` for signaling frames (`50`, `60`–`68`) and `close-codes.md`
   for reconnect decisions.

## Related documentation

* [WebSocket gateway](index.md) — overall lifecycle and payload shape.
* [Gateway connection flow](connection.md) — identify, heartbeat, and resume.
* [Gateway opcodes](opcodes.md) — all opcodes, including `50` and `60`–`68`.
* [Gateway intents](intents.md) — bitmask values and privileged-intent rejection.
* [Gateway close codes](close-codes.md) — which closes are resumable and what to do next.
