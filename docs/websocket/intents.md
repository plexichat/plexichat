# Gateway intents

Gateway intents are a per-connection bitmask sent in `IDENTIFY` (`op: 2`). The
gateway uses it to decide which `DISPATCH` (`op: 0`) event families reach a
socket. Intents are a **delivery filter**, not authorization: token
verification, resource access, and per-event scope checks still apply.

Authoritative committed source: `src/core/events/types.py` (`GatewayIntent`,
`EventType`), `src/api/websocket/intents.py`, `src/core/events/router.py`,
`src/api/websocket/handlers/connection.py`, and
`src/api/websocket/opcodes.py`.

## Quick reference

| Quantity | Value | Source |
|----------|-------|--------|
| `DEFAULT_INTENTS` | `3178237` | `GatewayIntent.default_intents()` — bits `0, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 20, 21` |
| `ALL_INTENTS` / `ALLOWED_INTENTS` | `4194303` | `GatewayIntent.all_intents()` — every declared bit, `(1 << 22) - 1` |
| `PRIVILEGED_INTENTS` | `33026` | `GatewayIntent.privileged_intents()` — `1<<1 \| 1<<8 \| 1<<15` |
| `0` | `0` | Valid mask; withholds every event that has an intent gate |

`IDENTIFY` uses `DEFAULT_INTENTS` when the `intents` field is omitted. The
default deliberately includes `ARTIFACTS` and `SUMS` so collaborative
features work without extra configuration. It excludes the three privileged
bits and bits `16`–`19`.

## Intent catalog

"Default" means the bit is present in `3178237`. "Privileged" means the bit is
in `33026` and is rejected at `IDENTIFY` (see
[Privileged intents](#privileged-intents)).

| Bit | Name | Default | Privileged | What it gates in the committed router |
|-----|------|---------|------------|----------------------------------------|
| `1<<0` | `GUILDS` | Yes | No | `GUILD_CREATE`, `GUILD_UPDATE`, `GUILD_DELETE`, `GUILD_ROLE_CREATE`, `GUILD_ROLE_UPDATE`, `GUILD_ROLE_DELETE`, `CHANNEL_CREATE`, `CHANNEL_UPDATE`, `CHANNEL_DELETE`, `CHANNEL_PINS_UPDATE`, `THREAD_CREATE`, `THREAD_UPDATE`, `THREAD_DELETE` |
| `1<<1` | `GUILD_MEMBERS` | No | **Yes** | `GUILD_MEMBER_ADD`, `GUILD_MEMBER_REMOVE`, `GUILD_MEMBER_UPDATE`, `GUILD_MEMBERS_CHUNK` |
| `1<<2` | `GUILD_BANS` | Yes | No | `GUILD_BAN_ADD`, `GUILD_BAN_REMOVE` |
| `1<<3` | `GUILD_EMOJIS` | Yes | No | `GUILD_EMOJIS_UPDATE`, `GUILD_STICKERS_UPDATE` |
| `1<<4` | `GUILD_INTEGRATIONS` | Yes | No | Declared, but no `EventType` is mapped to it in `EVENT_INTENT_MAP` |
| `1<<5` | `GUILD_WEBHOOKS` | Yes | No | `WEBHOOKS_UPDATE` |
| `1<<6` | `GUILD_INVITES` | Yes | No | `INVITE_CREATE`, `INVITE_DELETE` |
| `1<<7` | `GUILD_VOICE_STATES` | Yes | No | `VOICE_STATE_UPDATE` |
| `1<<8` | `GUILD_PRESENCES` | No | **Yes** | `PRESENCE_UPDATE`; also gates the real presence values embedded in `GUILD_MEMBERS_CHUNK` |
| `1<<9` | `GUILD_MESSAGES` | Yes | No | Guild-scoped `MESSAGE_CREATE`, `MESSAGE_UPDATE`, `MESSAGE_DELETE`, `MESSAGE_DELETE_BULK`, `POLL_UPDATE`, plus `MESSAGE_ACK` and `MESSAGE_BOOKMARK_ADD`/`MESSAGE_BOOKMARK_REMOVE` when guild-scoped or scope-less |
| `1<<10` | `GUILD_MESSAGE_REACTIONS` | Yes | No | Guild-scoped `MESSAGE_REACTION_ADD`, `MESSAGE_REACTION_REMOVE`, `MESSAGE_REACTION_REMOVE_ALL`, `MESSAGE_REACTION_REMOVE_EMOJI` |
| `1<<11` | `GUILD_MESSAGE_TYPING` | Yes | No | Guild-scoped `TYPING_START`, `TYPING_STOP` |
| `1<<12` | `DIRECT_MESSAGES` | Yes | No | DM-scoped `MESSAGE_CREATE`, `MESSAGE_UPDATE`, `MESSAGE_DELETE`, `MESSAGE_DELETE_BULK`, `POLL_UPDATE`, `MESSAGE_ACK`, `MESSAGE_BOOKMARK_ADD`, `MESSAGE_BOOKMARK_REMOVE`; also controls message body on DM frames |
| `1<<13` | `DIRECT_MESSAGE_REACTIONS` | Yes | No | DM-scoped reaction add/remove/remove-all/remove-emoji events |
| `1<<14` | `DIRECT_MESSAGE_TYPING` | Yes | No | DM-scoped `TYPING_START`, `TYPING_STOP` |
| `1<<15` | `MESSAGE_CONTENT` | No | **Yes** | Not an event gate: controls privileged content fields on otherwise authorized frames. Privileged and rejected at `IDENTIFY` |
| `1<<16` | `SCHEDULED_EVENTS` | No | No | Declared, but no `EventType` is mapped to it in the committed router |
| `1<<17` | `THREADS` | No | No | Declared, but no `EventType` is mapped to it; `THREAD_*` events actually require `GUILDS` |
| `1<<18` | `AUTOMOD` | No | No | Declared, but no `EventType` is mapped to it |
| `1<<19` | `AUDIT_LOG` | No | No | Declared, but no `EventType` is mapped to it |
| `1<<20` | `ARTIFACTS` | Yes | No | `ARTIFACT_CREATE`, `ARTIFACT_UPDATE`, `ARTIFACT_DELETE`, `ARTIFACT_OP`; artifact fabric opcodes are `60`–`63` and `68` |
| `1<<21` | `SUMS` | Yes | No | `WORKBOOK_UPDATE`, `SUM_OPERATION`, `SUM_PRESENCE`; PlexiSum fabric opcodes are `64`–`67` |

A declared bit with no router mapping does not currently withhold any event:
the router is default-allow for unmapped event types. That is why `0` is not
a "silence everything" switch — session frames such as `READY` and `RESUMED`,
and other unmapped events (for example notifications and ratchet updates),
still dispatch. See [Gateway events](events.md) for the full event list.

## How the gate is evaluated

`src/core/events/router.py` holds `EVENT_INTENT_MAP`, `DM_EVENT_INTENT_MAP`,
and `GUILD_MESSAGE_EVENTS`. `src/api/websocket/intents.py` adds a compensating
gate and fail-closed validation. For each candidate recipient:

1. An invalid mask (non-integer, boolean, negative, above `4194303`, or with
   unknown bits) withholds the event before any cache lookup.
2. The event is classified as DM when `server_id is None` and
   `channel_id is not None`. DM events consult `DM_EVENT_INTENT_MAP`; a DM
   event absent from that table is allowed through.
3. Guild events first require `GUILD_MESSAGES` for
   `MESSAGE_CREATE`/`UPDATE`/`DELETE`/`DELETE_BULK`, then consult
   `EVENT_INTENT_MAP`. An event absent from that table is allowed through.
4. `MESSAGE_ACK`, `MESSAGE_BOOKMARK_ADD`, and `MESSAGE_BOOKMARK_REMOVE` are
   absent from both router tables. They are gated explicitly:
   `DIRECT_MESSAGES` for DM-classified emits, `GUILD_MESSAGES` otherwise.
5. An event with no legitimate DM counterpart still has its guild requirement
   enforced even if its emitted shape is DM-classified. This prevents
   artifact, workbook, presence, and similar events from leaking to sockets
   that never requested their intent.
6. Decisions are memoized by `(event type, scope class, intent mask)`, so a DM
   verdict can never be reused for a guild event of the same type.

### Event-to-intent map

| Guild-scoped event | Required bit |
|--------------------|--------------|
| `GUILD_CREATE`, `GUILD_UPDATE`, `GUILD_DELETE`, `GUILD_ROLE_*`, `CHANNEL_*`, `THREAD_CREATE`, `THREAD_UPDATE`, `THREAD_DELETE` | `GUILDS` |
| `GUILD_MEMBER_ADD`, `GUILD_MEMBER_REMOVE`, `GUILD_MEMBER_UPDATE`, `GUILD_MEMBERS_CHUNK` | `GUILD_MEMBERS` (privileged) |
| `GUILD_BAN_ADD`, `GUILD_BAN_REMOVE` | `GUILD_BANS` |
| `GUILD_EMOJIS_UPDATE`, `GUILD_STICKERS_UPDATE` | `GUILD_EMOJIS` |
| `WEBHOOKS_UPDATE` | `GUILD_WEBHOOKS` |
| `INVITE_CREATE`, `INVITE_DELETE` | `GUILD_INVITES` |
| `VOICE_STATE_UPDATE` | `GUILD_VOICE_STATES` |
| `PRESENCE_UPDATE` | `GUILD_PRESENCES` (privileged) |
| `MESSAGE_CREATE`, `MESSAGE_UPDATE`, `MESSAGE_DELETE`, `MESSAGE_DELETE_BULK`, `POLL_UPDATE` | `GUILD_MESSAGES` |
| `MESSAGE_REACTION_ADD`, `MESSAGE_REACTION_REMOVE`, `MESSAGE_REACTION_REMOVE_ALL`, `MESSAGE_REACTION_REMOVE_EMOJI` | `GUILD_MESSAGE_REACTIONS` |
| `TYPING_START`, `TYPING_STOP` | `GUILD_MESSAGE_TYPING` |
| `ARTIFACT_CREATE`, `ARTIFACT_UPDATE`, `ARTIFACT_DELETE`, `ARTIFACT_OP` | `ARTIFACTS` |
| `WORKBOOK_UPDATE`, `SUM_OPERATION`, `SUM_PRESENCE` | `SUMS` |

| DM-scoped event | Required bit |
|-----------------|--------------|
| `MESSAGE_CREATE`, `MESSAGE_UPDATE`, `MESSAGE_DELETE`, `MESSAGE_DELETE_BULK`, `POLL_UPDATE` | `DIRECT_MESSAGES` |
| `MESSAGE_REACTION_ADD`, `MESSAGE_REACTION_REMOVE`, `MESSAGE_REACTION_REMOVE_ALL`, `MESSAGE_REACTION_REMOVE_EMOJI` | `DIRECT_MESSAGE_REACTIONS` |
| `TYPING_START`, `TYPING_STOP` | `DIRECT_MESSAGE_TYPING` |
| `MESSAGE_ACK`, `MESSAGE_BOOKMARK_ADD`, `MESSAGE_BOOKMARK_REMOVE` | `DIRECT_MESSAGES` (explicit gate) |

## Requesting intents in IDENTIFY

`IDENTIFY` validation lives in `src/api/websocket/handlers/connection.py` and
`src/api/websocket/intents.py`:

* `intents` is optional and defaults to `3178237`.
* It must be a genuine integer (booleans are rejected), `0`–`4194303`, with
  no bits outside the 22 declared flags.
* A malformed mask closes the socket with `4013 INVALID_INTENTS`.
* Any privileged bit closes the socket with `4014 DISALLOWED_INTENTS` **before
  a session is created**, so a later `RESUME` cannot regain that mask.

```json
{
  "op": 2,
  "d": {
    "token": "SESSION_OR_BOT_TOKEN",
    "properties": {"os": "linux", "browser": "docs", "device": "docs"},
    "compress": false,
    "intents": 3178237
  }
}
```

Compute a smaller mask from the enum (requires the backend package on
`PYTHONPATH`):

```python
from src.core.events.types import GatewayIntent

mask = int(
    GatewayIntent.GUILDS
    | GatewayIntent.GUILD_MESSAGES
    | GatewayIntent.DIRECT_MESSAGES
    | GatewayIntent.ARTIFACTS
    | GatewayIntent.SUMS
)
assert mask == 3150337
```

A minimal client using the `websockets` package:

```python
import asyncio
import json

import websockets

GATEWAY_URL = "wss://gateway.example.com/gateway"  # replace with your server URL
TOKEN = "SESSION_OR_BOT_TOKEN"
INTENTS = 3178237


async def main():
    async with websockets.connect(GATEWAY_URL) as ws:
        hello = json.loads(await ws.recv())
        assert hello["op"] == 10, hello  # HELLO
        await ws.send(json.dumps({
            "op": 2,
            "d": {
                "token": TOKEN,
                "properties": {"os": "linux", "browser": "docs", "device": "docs"},
                "intents": INTENTS,
            },
        }))
        ready = json.loads(await ws.recv())
        print(ready.get("t"), ready.get("d", {}).get("session_id"))


asyncio.run(main())
```

See [Gateway connection flow](connection.md) for `HELLO`, heartbeats, and
`RESUME`. A resumed session reuses its stored mask, and every replayed event
is filtered again with that mask.

## Privileged intents

`GUILD_MEMBERS` (`1<<1`), `GUILD_PRESENCES` (`1<<8`), and `MESSAGE_CONTENT`
(`1<<15`) are privileged. The live gateway has no approval grant step:
`handle_identify` rejects **any** mask containing one of these bits with
`4014 DISALLOWED_INTENTS`. Including all-intents (`4194303`) therefore fails
for the same reason. Request only the non-privileged bits you need.

The helper module `src/core/applications/gateway.py` describes a bot
verification model, but the IDENTIFY path does not call it; do not rely on it
to approve a gateway mask.

Two practical consequences:

* `GUILD_MEMBERS_CHUNK` requires `GUILD_MEMBERS`. Its real presence values are
  a separate privileged payload: without `GUILD_PRESENCES` the handler leaves
  members at `offline` rather than reading their status. Both bits are
  privileged, so member chunks with live presence are not available to a
  normal gateway connection.
* `MESSAGE_CONTENT` does not gate whole events. It controls content fields on
  otherwise authorized frames: `message_content` on `MESSAGE_BOOKMARK_ADD`/
  `MESSAGE_BOOKMARK_REMOVE`, and `content` / `content_preview` on
  `NOTIFICATION_CREATE`. Those fields are blanked at send time when the
  viewer lacks the bit; for DM-classified frames the content check uses
  `DIRECT_MESSAGES` instead.

## Intents are not OAuth scopes or permissions

OAuth scopes are a separate authorization concept for external applications,
defined in `src/core/applications/oauth/scopes.py` and documented in
[OAuth scopes](../oauth-scopes.md). There is no gateway scope; `IDENTIFY`
verifies the token and never reads an OAuth scope list. Likewise, a matching
intent bit does not grant access to a server, channel, artifact, or workbook —
per-event access checks still run. Bot tokens are bound to the bot's own
account on the gateway socket, not to the owner's account.

## Error handling

| Close code | Cause | Action |
|------------|-------|--------|
| `4013 INVALID_INTENTS` | Wrong type, out of range, or unknown bits | Fix the bitmask and reconnect with a fresh `IDENTIFY` |
| `4014 DISALLOWED_INTENTS` | A privileged bit was requested | Remove `GUILD_MEMBERS`, `GUILD_PRESENCES`, and `MESSAGE_CONTENT`; reconnect |

Events blocked by intents produce no error frame; they are simply not
dispatched. For the complete code list and resume rules, see
[Gateway close codes](close-codes.md). Fabric opcode values and directions are
in [Gateway opcodes](opcodes.md).

## Related documentation

* [WebSocket gateway](README.md) — page index and protocol overview.
* [Gateway overview](index.md) — lifecycle and payload envelope.
* [Gateway connection flow](connection.md) — identify, heartbeat, and resume.
* [Gateway events](events.md) — dispatch event types and payloads.
* [Gateway opcodes](opcodes.md) — opcode values, including fabric opcodes.
* [Gateway close codes](close-codes.md) — `4013` and `4014` handling.
* [OAuth scopes](../oauth-scopes.md) — the separate OAuth2 scope model.
