# Data types

This page describes the wire formats shared by the Plexichat REST API and the WebSocket gateway. Every field table below is taken from the committed response schemas; the source files are listed at the end of this page.

| Convention | Wire representation |
| --- | --- |
| Snowflake (any entity or ID field) | String containing an unsigned decimal integer |
| `created_at`, `edited_at`, `expires_at`, `joined_at`, and other entity timestamps | Integer Unix time in **milliseconds** |
| Optional field absent or unset | `null` (servers may also omit it) |
| Boolean | JSON `true` / `false` |
| Enumerated string | Lower-case string from the documented set |

## Snowflake IDs

Every entity ID is a Twitter-style Snowflake: a 64-bit integer that is **serialized as a decimal string** in JSON. Sending it as a string prevents JavaScript clients from losing precision above `Number.MAX_SAFE_INTEGER`.

```json
{ "id": "123456789012345678" }
```

The generator is `src/utils/encryption/core/snowflake.py`.

### Bit layout

```
 63  62                  22 21     17 16     12 11          0
+----+---------------------+---------+---------+-------------+
| 0  | 41-bit timestamp    | 5-bit   | 5-bit   | 12-bit      |
|    | (ms since epoch)    | datacenter | worker | sequence  |
+----+---------------------+---------+---------+-------------+
```

| Bits | Field | Description |
| --- | --- | --- |
| 63 | Unused | Always `0`, so the value stays positive in signed 64-bit systems. |
| 62–22 | Timestamp | Milliseconds since the Plexichat epoch (41 bits). |
| 21–17 | Datacenter ID | `0`–`31` (5 bits). |
| 16–12 | Worker ID | `0`–`31` (5 bits). |
| 11–0 | Sequence | Per-millisecond sequence counter, `0`–`4095` (12 bits). |

The compose step is:

```python
((timestamp - epoch) << 22) | (datacenter_id << 17) | (worker_id << 12) | sequence
```

### Epoch

The epoch is `2024-01-01T00:00:00Z` = `1704067200000` milliseconds since the Unix epoch. The timestamp stored in a Snowflake is `unix_ms - 1704067200000`.

### Worker and datacenter IDs

Both fields must be in `0`–`31`; out-of-range constructor values raise `ValueError`.

- `PLEXICHAT_WORKER_ID` and `PLEXICHAT_DATACENTER_ID` are read first. Each is parsed as an integer modulo 32, so any integer is accepted and reduced into range.
- If either variable is unset, the generator derives one shared 10-bit node identity from `sha256(hostname)[:2] & 0x3FF` XORed with `pid & 0x3FF`. The high 5 bits become the datacenter ID and the low 5 bits the worker ID. The derivation is cached per `(hostname, pid)`; if the hostname cannot be read, a random per-process fallback is used so replicas never collapse onto one identity.
- In multi-replica deployments a Valkey coordinator can rebind a generator to an assigned `(datacenter_id, worker_id)` pair before the server starts serving requests.

For distributed deployments, set both environment variables explicitly (or let the coordinator assign them) so no two workers emit the same `(timestamp, sequence)` pair.

### Accepted input and bounds

A Snowflake is a non-negative integer no greater than `2**63 - 1` (`SNOWFLAKE_MAX`). String input must be an ASCII decimal integer: surrounding whitespace, a leading `+`, and leading zeros are normalized away, but Unicode digit homoglyphs, underscores, negatives, and out-of-range values are rejected by both request schemas and path/query parsing. `0` is accepted as a schema-level "no id / clear" sentinel; path and query ID parsing requires at least `1`.

### Extracting the fields

`SnowflakeGenerator.parse()` returns the four components. The same arithmetic, written as standalone functions:

```python
EPOCH = 1704067200000  # 2024-01-01T00:00:00Z

def parse_snowflake(value: str | int) -> dict:
    n = int(value)
    return {
        "timestamp": (n >> 22) + EPOCH,       # ms since Unix epoch
        "datacenter_id": (n >> 17) & 0x1F,
        "worker_id": (n >> 12) & 0x1F,
        "sequence": n & 0xFFF,
    }

fields = parse_snowflake("123456789012345678")
print(fields["timestamp"], fields["worker_id"])
```

```javascript
const EPOCH = 1704067200000n;

function parseSnowflake(id) {
  const n = BigInt(id);
  return {
    timestamp: (n >> 22n) + EPOCH, // ms since Unix epoch
    datacenterId: Number((n >> 17n) & 0x1Fn),
    workerId: Number((n >> 12n) & 0x1Fn),
    sequence: Number(n & 0xFFFn),
  };
}

console.log(parseSnowflake("123456789012345678"));
```

To recover a `datetime` or `Date`, convert the `timestamp` field from the parse result using the conversion below. The ID's timestamp is accurate to the millisecond, so there is no need to also read `created_at` for that purpose.

## Timestamps

Entity timestamps (`created_at`, `updated_at`, `edited_at`, `expires_at`, `joined_at`, `last_seen`, and similar fields on the response models below) are **integer Unix time in milliseconds**. Core managers produce them with `timestamp_ms()` = `int(time.time() * 1000)`. The same integer is used for message events on the gateway; see the [message events section of the WebSocket guide](client-development/websocket.md#message-events).

```json
{
  "created_at": 1704067200000,
  "edited_at": null
}
```

| Context | Encoding | Example |
| --- | --- | --- |
| REST entity fields | Unix milliseconds (integer) | `1704067200000` |
| Gateway message events (`MESSAGE_CREATE`, `MESSAGE_UPDATE`) | Unix milliseconds (integer) | `1705314600000` |

A few payloads use an ISO 8601 string instead: for example the gateway's `GUILD_MEMBER_ADD.joined_at` compatibility field and `ServerStatusResponse.restart_at`. Treat those two fields as strings, not milliseconds.

### Converting timestamps

```python
from datetime import datetime, timezone

# Unix milliseconds → datetime
dt = datetime.fromtimestamp(1704067200000 / 1000, tz=timezone.utc)

# datetime → Unix milliseconds
timestamp_ms = int(dt.timestamp() * 1000)
```

```javascript
// Unix milliseconds → Date
const date = new Date(1705314600000);

// Date → Unix milliseconds
const timestampMs = date.getTime();
```

## Nullable fields

A field marked `?` in a table is optional. It is returned as `null` when unset (some endpoints omit it entirely).

```json
{
  "avatar_url": null,
  "description": null
}
```

## Pagination

List endpoints use cursor-based pagination keyed by Snowflake IDs. The message list route is `GET /api/v1/channels/{channel_id}/messages`.

| Query parameter | Type | Description |
| --- | --- | --- |
| `limit` | integer | Items per page, `1`–`100`; default `50`. |
| `before` | Snowflake string | Return older messages (ID less than this cursor). |
| `after` | Snowflake string | Return newer messages (ID greater than this cursor). |

```
GET /api/v1/channels/123456789012345678/messages?limit=50&before=234567890123456789
```

`before` and `after` are mutually exclusive at the storage layer (`before` wins). The response is a plain JSON array of message objects. Fetch pages until an empty array is returned, using the last item's `id` as the next `before` cursor:

```python
import requests

BASE = "https://api.plexichat.com/api/v1"
TOKEN = "<your session token>"

def fetch_all_messages(channel_id: str) -> list:
    messages, before = [], None
    while True:
        params = {"limit": 100}
        if before is not None:
            params["before"] = before
        response = requests.get(
            f"{BASE}/channels/{channel_id}/messages",
            headers={"Authorization": f"Bearer {TOKEN}"},
            params=params,
            timeout=30,
        )
        response.raise_for_status()
        batch = response.json()
        if not batch:
            break
        messages.extend(batch)
        before = batch[-1]["id"]
    return messages
```

```javascript
const BASE = "https://api.plexichat.com/api/v1";
const TOKEN = "<your session token>";

async function fetchAllMessages(channelId) {
  const messages = [];
  let before = null;
  while (true) {
    const params = new URLSearchParams({ limit: "100" });
    if (before !== null) params.set("before", before);
    const response = await fetch(`${BASE}/channels/${channelId}/messages?${params}`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const batch = await response.json();
    if (batch.length === 0) break;
    messages.push(...batch);
    before = batch[batch.length - 1].id;
  }
  return messages;
}
```

See the [Messages API](api/messages.md) for endpoint details.

## Version strings

Version strings follow PEP 440. The canonical pattern is:

```
[epoch!]X.Y.Z[aN|bN|rcN][.postN][.devN][+local]
```

| Component | Form | Notes |
| --- | --- | --- |
| `epoch` | `N!` | Optional; defaults to `0`. |
| `release` | `X.Y.Z` | One or more non-negative integers; the major part must be `>= 1`. |
| `pre` | `aN`, `bN`, `rcN` | Aliases `alpha`, `beta`, `candidate` are accepted and canonicalized. |
| `post` | `.postN` | Positive integer. |
| `dev` | `.devN` | Non-negative integer. |
| `local` | `+local` | Dot-separated local segment. |

Examples: `1.0.0a1`, `2.1.0rc3`, `1.0.0`, `1.0.0.post1`. Whitespace is stripped and the string is lower-cased before parsing; newlines and NUL bytes are rejected. Invalid strings raise `InvalidVersionError`.

Ordering is epoch, then release (missing segments count as `0`), then pre-release (a bare release is greater than any pre-release; `a < b < rc`), then post-release (present is greater than absent), then dev-release (present is less than absent), then local segment.

```python
from src.utils.common_utils.utils.version.core import compare_versions

assert compare_versions("1.0.0.dev1", "1.0.0a1") < 0
assert compare_versions("1.0.0a1", "1.0.0b1") < 0
assert compare_versions("1.0.0rc1", "1.0.0") < 0
assert compare_versions("1.0.0", "1.0.0.post1") < 0
```

## Booleans, arrays, and objects

Booleans are JSON booleans:

```json
{ "nsfw": false, "pinned": true }
```

Collections use the natural JSON type. Every ID inside an array is still a string:

```json
{
  "attachments": [],
  "embeds": [],
  "roles": ["123456789012345678", "234567890123456789"]
}
```

Nested objects are ordinary JSON objects:

```json
{
  "user": {
    "id": "123456789012345678",
    "username": "johndoe"
  }
}
```

## Core entity schemas

### User

Returned by the [Users API](api/users.md) as `UserPublicResponse`.

```json
{
  "id": "123456789012345678",
  "username": "johndoe",
  "avatar_url": null,
  "created_at": 1704067200000,
  "badges": []
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string (Snowflake) | User ID. |
| `username` | string | `3`–`32` characters on update. |
| `avatar_url` | string? | Must reference the user's uploaded avatar at `/api/v1/avatars/users/{user_id}`; arbitrary URLs are rejected. |
| `created_at` | integer (ms) | Account creation time. |
| `badges` | string[] | Profile badges. |

For an exact creation time, decode the Snowflake ID rather than relying on a lower-precision timestamp.

### Server

Returned by the [Servers API](api/servers.md) as `ServerResponse`.

```json
{
  "id": "123456789012345678",
  "name": "My Server",
  "description": "A cool server",
  "icon_url": null,
  "owner_id": "123456789012345678",
  "member_count": 150,
  "default_channel_id": null,
  "verification_level": 0,
  "default_message_notifications": 0,
  "max_reactions_per_message": 20,
  "created_at": 1704067200000
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string (Snowflake) | Server ID. |
| `name` | string | `2`–`100` characters. |
| `description` | string? | At most `1000` characters. |
| `icon_url` | string? | Icon URL, or `null`. |
| `owner_id` | string (Snowflake) | Owning user ID. |
| `member_count` | integer | Defaults to `0`. |
| `default_channel_id` | string? (Snowflake) | Channel selected on join. |
| `verification_level` | integer | `0`–`4`, default `0`. |
| `default_message_notifications` | integer | `0`–`1`, default `0`. |
| `max_reactions_per_message` | integer | `1`–`200`, default `20`. |
| `created_at` | integer (ms) | Creation time. |

### Channel

Returned by the [Channels API](api/channels.md) as `ChannelResponse`.

```json
{
  "id": "123456789012345678",
  "server_id": "987654321098765432",
  "name": "general",
  "channel_type": "text",
  "topic": "General discussion",
  "position": 0,
  "category_id": null,
  "nsfw": false,
  "slowmode_seconds": 0,
  "read_receipts_enabled": true,
  "created_at": 1704067200000,
  "recipient_id": null,
  "recipient": null
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string (Snowflake) | Channel ID. |
| `server_id` | string (Snowflake) | Owning server ID. |
| `name` | string | `1`–`100` characters. |
| `channel_type` | string | One of `text`, `voice`, `announcement`, `stage`. |
| `topic` | string? | At most `1024` characters. |
| `position` | integer | Default `0`. |
| `category_id` | string? (Snowflake) | Parent category, if any. |
| `nsfw` | boolean | Default `false`. |
| `slowmode_seconds` | integer | `0`–`21600`. |
| `read_receipts_enabled` | boolean | Default `true`. |
| `created_at` | integer (ms) | Creation time. |
| `recipient_id` | string? (Snowflake) | DM channels only. |
| `recipient` | object? | Public recipient profile; DM channels only. |

DMs and personal notes use their own response shapes: `DMChannelResponse` has `channel_type: "dm"` plus `recipient_id`, `recipient`, and `last_message_id`; `NotesChannelResponse` has `channel_type: "notes"`, `name: "Personal Notes"`, `last_message_id`, and `last_message_at` (milliseconds).

#### Channel types

| Value | Description |
| --- | --- |
| `text` | Text channel for messages. |
| `voice` | Voice channel for audio. |
| `announcement` | Broadcast channel. |
| `stage` | Moderated audio event channel. |

`category` is **not** a channel type: categories are separate records, and a channel points at its parent with `category_id`. DM channels carry `dm` (or `group_dm` internally); personal notes carry `notes`.

### Message

Returned by the [Messages API](api/messages.md) as `MessageResponse`. Gateway `MESSAGE_CREATE` and `MESSAGE_UPDATE` use this same flat shape; see the [WebSocket guide](client-development/websocket.md#message-events).

```json
{
  "id": "123456789012345678",
  "channel_id": "987654321098765432",
  "author_id": "111222333444555666",
  "content": "Hello, world!",
  "created_at": 1705314600000,
  "edited_at": null,
  "deleted": false,
  "reply_to_id": null,
  "attachments": [],
  "embeds": [],
  "pinned": false,
  "status": "sent",
  "delivery_count": 0,
  "read_count": 0,
  "read": false,
  "read_by": [],
  "author_username": "johndoe",
  "author_avatar_url": null,
  "author_badges": [],
  "mentions": [],
  "reactions": [],
  "metadata": null,
  "poll": null,
  "poll_results": null
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `channel_id`, `author_id` | string (Snowflake) | Message, channel, and author IDs. |
| `content` | string? | At most `4000` characters on send/edit. |
| `created_at` | integer (ms) | Creation time. |
| `edited_at` | integer? (ms) | Last edit time, or `null`. |
| `deleted` | boolean | `true` renders a "deleted by user" tombstone. |
| `reply_to_id` | string? (Snowflake) | Reply target. |
| `attachments` | Attachment[] | At most `10` on send. |
| `embeds` | object[] | At most `10` on send. |
| `pinned` | boolean | Default `false`. |
| `status` | string? | `sent`, `delivered`, or `read` for the current user. |
| `delivery_count`, `read_count` | integer | Delivery/read totals. |
| `read` | boolean | Whether the current user has read it. |
| `read_by` | ReaderInfo[] | Users who read it (`id`, `username`, `avatar_url`). |
| `author_username`, `author_avatar_url` | string? | Denormalized author display data. |
| `author_badges` | string[] | Author profile badges. |
| `mentions` | string[] | IDs of mentioned users. |
| `reactions` | Reaction[] | Reaction objects. |
| `metadata` | object? | Additional server metadata. |
| `poll`, `poll_results` | object? | Attached poll and results. |

An `AttachmentResponse` has `id` (Snowflake string), `filename`, `content_type`, `size` (integer bytes), `url`, and `hash` (SHA-256 hex, optional). A moderation removal is delivered as a `MESSAGE_UPDATE` with `deleted: true` or `metadata.automod_removed: true`, not as content you should render.

### Role

Defined in `RoleResponse` (server roles are also available through the [Servers API](api/servers.md)).

```json
{
  "id": "123456789012345678",
  "server_id": "987654321098765432",
  "name": "Moderator",
  "color": "#5865F2",
  "position": 2,
  "permissions": { "messages.manage": true },
  "hoist": true,
  "mentionable": false,
  "is_default": false
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `server_id` | string (Snowflake) | Role and server IDs. |
| `name` | string | `1`–`100` characters. |
| `color` | string? | `#RRGGBB` hex on input; `null` when unset. |
| `position` | integer | Default `0`. |
| `permissions` | object | Map of permission name to boolean. |
| `hoist` | boolean | Display separately in the member list. |
| `mentionable` | boolean | Whether the role can be mentioned. |
| `is_default` | boolean | `true` for the `@everyone` role. |

### Invite

Returned as `InviteResponse` from the [Servers API](api/servers.md) and as `ChannelInviteResponse` from the [Channels API](api/channels.md).

```json
{
  "code": "aBcDeF",
  "server_id": "123456789012345678",
  "channel_id": "987654321098765432",
  "inviter_id": "111222333444555666",
  "uses": 3,
  "max_uses": 0,
  "max_age": 86400,
  "temporary": false,
  "created_at": 1704067200000,
  "expires_at": 1704153600000
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `code` | string | Human-readable invite code (not a Snowflake). |
| `server_id` | string (Snowflake) | Target server. |
| `channel_id` | string? (Snowflake) | Target channel, if any. |
| `inviter_id` | string? (Snowflake) | Inviting user, if known. |
| `inviter` | object? | Public inviter profile, if resolved. |
| `uses` | integer | Times used. |
| `max_uses` | integer | `0` means unlimited; at most `10000` on create. |
| `max_age` | integer | Seconds; `0` means never expires; `0`–`2592000` on create, default `86400`. |
| `temporary` | boolean | Grants temporary membership. |
| `created_at` | integer? (ms) | Creation time. |
| `expires_at` | integer? (ms) | Expiry time. |

### Webhook

Returned by the [Webhooks API](api/webhooks.md) as `WebhookResponse`.

```json
{
  "id": "123456789012345678",
  "channel_id": "987654321098765432",
  "server_id": "123456789012345678",
  "creator_id": "111222333444555666",
  "name": "Build bot",
  "avatar_url": null,
  "require_signed_deliveries": false,
  "created_at": 1704067200000
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `channel_id`, `server_id`, `creator_id` | string (Snowflake) | Webhook, channel, server, and creator IDs. |
| `name` | string | `1`–`80` characters. |
| `avatar_url` | string? | Absolute `http(s)` URL, or `null`. |
| `token` | string? | Returned only on create; treat it as a secret. |
| `url` | string? | Returned only on create. |
| `require_signed_deliveries` | boolean | Reject executions without a valid Ed25519 signature. |
| `created_at` | integer (ms) | Creation time. |

Executing a webhook accepts `content` (at most `2000` characters), `username`, `avatar_url`, up to `10` embeds, and an optional `thread_id` (Snowflake string).

### Artifact

Artifacts are persistent collaborative records (whiteboards, transcripts, uploads, and similar). See [Artifacts](features/artifacts.md) and `ArtifactResponse`.

```json
{
  "id": "123456789012345678",
  "conversation_id": null,
  "channel_id": "987654321098765432",
  "server_id": "123456789012345678",
  "author_id": "111222333444555666",
  "artifact_type": "whiteboard",
  "title": "Project board",
  "summary": null,
  "status": "live",
  "recorded": false,
  "has_transcript": false,
  "payload": {},
  "expires_at": null,
  "created_at": 1704067200000,
  "updated_at": 1704067200000,
  "rev": 0
}
```

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string (Snowflake) | Artifact ID. |
| `conversation_id`, `channel_id`, `server_id` | string? (Snowflake) | Owning scope. |
| `author_id` | string (Snowflake) | Creating user. |
| `author_username`, `author_avatar_url` | string? | Server-resolved author display data. |
| `artifact_type` | string | One of the artifact types below. |
| `title` | string | `1`–`500` characters. |
| `summary` | string? | At most `2000` characters. |
| `status` | string | `live`, `completed`, or `archived`. |
| `recorded`, `has_transcript` | boolean | Flags. |
| `payload` | object | Type-specific JSON, at most `1` MB when serialized. |
| `retention_policy` | any? | Per-artifact retention override. |
| `expires_at` | integer? (ms) | Expiry time. |
| `license_feature` | string? | License feature gate. |
| `created_at`, `updated_at` | integer (ms) | Creation and last-update times. |
| `rev` | integer | Monotonic revision for optimistic concurrency. |
| `my_permissions` | object? | Server-computed `can_edit` / `can_view` for the requester. |

Updating an artifact may supply `rev` as an expected version; a mismatch is rejected with `409 Conflict` and the revision advances by one on success.

Artifact types: `voice_call`, `whiteboard`, `upload`, `file`, `transcript`, `future`, `plexiscribe`, `plexiscript`, `sum`. A missing persisted type maps to `future`; an unknown string is treated as schema drift and rejected.

## Enumerated string values

### Presence status

Accepted by the [Presence API](api/presence.md). See also [Gateway intents](websocket/intents.md).

| Value | Description |
| --- | --- |
| `online` | User is online. |
| `idle` | User is idle or away. |
| `dnd` | Do not disturb. |
| `invisible` | Appears offline to other users; your own status still reports `invisible`. |
| `offline` | User is offline. |

### Relationship status

Returned by the [Relationships API](api/relationships.md).

| Value | Description |
| --- | --- |
| `none` | No relationship. |
| `friend` | Mutual friendship. |
| `pending_incoming` | Incoming friend request. |
| `pending_outgoing` | Outgoing friend request. |
| `blocked` | User is blocked. |

## Source references

Every claim above is drawn from committed sources:

- Snowflake generator and parsing: `src/utils/encryption/core/snowflake.py`
- Snowflake bounds, ID types, and pagination params: `src/api/schemas/common.py`, `src/core/security/hardening/numbers.py`
- Core timestamp helpers: `src/core/base.py`
- Users: `src/api/schemas/users.py`
- Servers, roles, invites: `src/api/schemas/servers.py`, `src/core/servers/models.py`
- Channels and channel invites: `src/api/schemas/channels.py`
- Messages and attachments: `src/api/schemas/messages.py`, `src/api/routes/messages/messages_list.py`
- Webhooks: `src/api/schemas/webhooks.py`
- Artifacts: `src/api/schemas/artifacts.py`, `src/core/artifacts/models.py`
- Presence and relationships: `src/api/schemas/presence.py`, `src/api/schemas/relationships.py`, `src/core/relationships/models.py`
- Version strings: `src/api/schemas/version.py`, `src/utils/common_utils/utils/version/core.py`
- Gateway message payloads: `docs/client-development/websocket.md`
