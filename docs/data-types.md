# Data types on the wire

This page is the reference for the JSON representations shared by the Plexichat REST API and the WebSocket gateway. Every field table below is taken from the committed Pydantic response model named alongside it; the corresponding source files are listed in [Source references](#source-references).

## Conventions at a glance

| Concept | Wire representation |
| --- | --- |
| Entity or ID field (Snowflake) | String containing an unsigned decimal integer |
| `created_at`, `updated_at`, `edited_at`, `expires_at`, `joined_at`, `last_seen`, and similar | Integer Unix time in **milliseconds** |
| Optional field that is unset | `null`, or omitted entirely by some endpoints |
| Boolean | JSON `true` / `false` |
| Enumerated string | Lower-case string from the documented set |
| Collection | Native JSON array; every ID inside it is still a string |

## Snowflake identifiers

Every entity ID is a Twitter-style Snowflake: a 64-bit integer serialized as a **decimal string** so JavaScript clients do not lose precision above `Number.MAX_SAFE_INTEGER`. The shared response type is `SnowflakeID` in `src/api/schemas/common.py`. Two generators are in use, with **different epochs and bit splits**, so decode an ID only with the layout of the code that produced it (see [Bit layout](#bit-layout)).

```json
{ "id": "123456789012345678" }
```

### Bit layout

**Shared generator** (`SnowflakeGenerator` in `src/utils/encryption/core/snowflake.py`, used by the encryption/ratchet paths):

```text
 63  62                  22 21     17 16     12 11          0
+----+---------------------+---------+---------+-------------+
| 0  | 41-bit timestamp    | 5-bit   | 5-bit   | 12-bit      |
|    | (ms since epoch)    | datacenter | worker | sequence  |
+----+---------------------+---------+---------+-------------+
```

| Bits | Field | Range / meaning |
| --- | --- | --- |
| 63 | Unused | Always `0`, keeping the value positive in signed 64-bit systems. |
| 62–22 | Timestamp | Milliseconds since the Plexichat epoch (41 bits). |
| 21–17 | Datacenter ID | `0`–`31` (5 bits). |
| 16–12 | Worker ID | `0`–`31` (5 bits). |
| 11–0 | Sequence | Per-millisecond counter, `0`–`4095` (12 bits). |

The generator composes an ID as:

```python
((timestamp - epoch) << 22) | (datacenter_id << 17) | (worker_id << 12) | sequence
```

The epoch is `1704067200000` ms (`2024-01-01T00:00:00Z`); the stored timestamp is `unix_ms - epoch`.

**Legacy messaging generator** (`BaseService._compose_id` in `src/core/messaging/services/base.py`, used for message, conversation, attachment, pin and related IDs; the source comment calls it the legacy generator):

```text
 63                          22 21                 12 11          0
+-----------------------------+---------------------+-------------+
| 42-bit timestamp            | 10-bit machine id   | 12-bit      |
| (ms since epoch)            |                     | sequence    |
+-----------------------------+---------------------+-------------+
```

Its epoch is `1420070400000` ms (`2015-01-01T00:00:00Z`, the Discord epoch), and the 10-bit field is a single machine ID, not a datacenter/worker pair. Decoding a messaging ID with the shared layout's epoch reports a timestamp roughly nine years in the future.

### Worker and datacenter IDs (shared generator)

Constructor values outside `0`–`31` raise `ValueError`. Resolution order:

1. `PLEXICHAT_WORKER_ID` / `PLEXICHAT_DATACENTER_ID`, when set, are parsed as `int(raw) % 32`, so any integer is folded into range.
2. Otherwise one shared 10-bit node identity is derived as `int.from_bytes(sha256(hostname).digest()[:2], "big") & 0x3FF` XORed with `pid & 0x3FF`. The high five bits become the datacenter ID and the low five bits the worker ID. The derivation is cached per `(hostname, pid)`; if the hostname cannot be read, a random per-process fallback keeps replicas distinct.
3. A Valkey coordinator may call `rebind_node_id(worker_id, datacenter_id)` once at startup, before the server serves requests, to assign a unique pair to each replica.

For distributed deployments set both environment variables explicitly (or let the coordinator assign them) so two workers never emit the same `(timestamp, sequence)` pair.

The legacy messaging generator has no datacenter split: its 10-bit machine ID comes from `PLEXICHAT_MACHINE_ID` when set, otherwise from a hostname/PID derivation (or a random per-process fallback), and a Valkey coordinator can pin it.

### Accepted input and bounds

- The schema-level maximum is `SNOWFLAKE_MAX = 2**63 - 1` (`src/core/security/hardening/numbers.py`). `SnowflakeID` accepts non-negative integers and strings, rejects booleans, negatives and out-of-range values, and serializes as a string.
- String parsing uses the shared ASCII-only gate: leading/trailing whitespace, a leading `+` and leading zeros are normalized away; Unicode digit homoglyphs, PEP 515 underscores, negatives and out-of-range values are rejected.
- `0` is a valid schema-level sentinel ("no id / clear", e.g. clearing `system_channel_id`). Path and query parameters use `parse_id`, which requires at least `1`.

### Decoding a Snowflake

The snippet below decodes IDs from the **shared generator**. For legacy messaging IDs use the same shifts with `EPOCH = 1420070400000` and `machine_id: (n >> 12) & 0x3FF` (no datacenter/worker split).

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

For shared-generator IDs the result matches `SnowflakeGenerator.parse()`. Prefer the response's `created_at` field when you need an entity's timestamp: ID-derived time is only as reliable as your assumption about which generator produced the ID.

## Timestamps

Core managers produce entity timestamps with `timestamp_ms()` = `int(time.time() * 1000)` (`src/core/base.py`). REST response fields and gateway message payloads both carry Unix milliseconds:

| Context | Encoding | Example |
| --- | --- | --- |
| REST entity fields (`created_at`, `edited_at`, `expires_at`, …) | Unix milliseconds (integer) | `1704067200000` |
| Gateway `MESSAGE_CREATE` / `MESSAGE_UPDATE` | Unix milliseconds (integer) | `1705314600000` |

```python
from datetime import datetime, timezone

dt = datetime.fromtimestamp(1704067200000 / 1000, tz=timezone.utc)  # ms -> datetime
timestamp_ms = int(dt.timestamp() * 1000)                            # datetime -> ms
```

```javascript
const date = new Date(1705314600000);   // ms -> Date
const timestampMs = date.getTime();     // Date -> ms
```

Two fields are ISO 8601 strings instead: the gateway's `GUILD_MEMBER_ADD.joined_at` compatibility field and `ServerStatusResponse.restart_at`. Do not feed those through the millisecond conversion. See the [WebSocket gateway guide](client-development/websocket.md#message-events) for the gateway payloads.

## Nullable fields

A field declared optional in a response model is `null` when unset; some endpoints omit the key entirely. Treat both spellings as "no value":

```json
{ "avatar_url": null, "description": null }
```

## Pagination

List endpoints use cursor pagination keyed by Snowflake IDs. The message list route is `GET /api/v1/channels/{channel_id}/messages` and its query parameters (`PaginationParams` in `src/api/schemas/common.py` and the route in `src/api/routes/messages/messages_list.py`) are:

| Parameter | Type | Description |
| --- | --- | --- |
| `limit` | integer | Items per page, `1`–`100` (default `50`). |
| `before` | Snowflake string | Return older messages (ID below this cursor). |
| `after` | Snowflake string | Return newer messages (ID above this cursor). |

```text
GET /api/v1/channels/123456789012345678/messages?limit=50&before=234567890123456789
```

Both cursors are range-checked with `parse_id`; invalid values return `400`. When both are supplied the storage layer applies `before` and ignores `after`. The response is a plain JSON array of message objects. Page until an empty array is returned, using the last item's `id` as the next `before` cursor:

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

Endpoint details are in the [Messages API](api/messages.md).

## Version strings

Version negotiation uses PEP 440 strings parsed by `src/utils/common_utils/utils/version/core.py`. The accepted pattern is:

```text
[epoch!]X.Y.Z[aN|bN|rcN][.postN][.devN][+local]
```

| Component | Form | Notes |
| --- | --- | --- |
| `epoch` | `N!` | Optional; defaults to `0`. |
| `release` | `X.Y.Z` | One or more non-negative integers; the first part must be `>= 1`. |
| `pre` | `aN`, `bN`, `rcN` | Aliases `alpha`, `beta`, `candidate` are accepted and canonicalized. |
| `post` | `.postN` | Positive integer. |
| `dev` | `.devN` | Non-negative integer. |
| `local` | `+local` | Dot-separated local segment. |

Examples: `1.0.0a1`, `2.1.0rc3`, `1.0.0`, `1.0.0.post1`. Newlines, NUL bytes and malformed strings raise `InvalidVersionError`; the string is stripped and lower-cased before parsing. Ordering is epoch, then release (missing segments count as `0`), then pre-release (a bare release sorts above any pre-release, with `a < b < rc`), then post-release (present above absent), then dev-release (present below absent), then the local segment.

```python
from src.utils.common_utils.utils.version.core import compare_versions

assert compare_versions("1.0.0.dev1", "1.0.0a1") < 0
assert compare_versions("1.0.0a1", "1.0.0b1") < 0
assert compare_versions("1.0.0rc1", "1.0.0") < 0
assert compare_versions("1.0.0", "1.0.0.post1") < 0
```

Request schemas bound client versions at 128 characters and allow at most 16 supported versions (`src/api/schemas/version.py`).

## Scalars and collections

Booleans are JSON booleans, and collections use their natural JSON types. Every ID inside an array is still a string, and nested objects are ordinary JSON objects:

```json
{
  "nsfw": false,
  "pinned": true,
  "roles": ["123456789012345678", "234567890123456789"],
  "user": { "id": "123456789012345678", "username": "johndoe" }
}
```

## Core response schemas

### User

`UserPublicResponse` from `src/api/schemas/users.py`; returned by the [Users API](api/users.md).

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
| `avatar_url` | string? | Must reference `/api/v1/avatars/users/{user_id}`; arbitrary URLs are rejected on update. |
| `created_at` | integer (ms) | Account creation time. |
| `badges` | string[] | Profile badges. |

### Server

`ServerResponse` from `src/api/schemas/servers.py`; returned by the [Servers API](api/servers.md).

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
| `id`, `owner_id` | string (Snowflake) | Server and owner IDs. |
| `name` | string | `2`–`100` characters on create/update. |
| `description` | string? | At most `1000` characters. |
| `icon_url` | string? | Icon URL or `null`; outbound-URL validated on update. |
| `member_count` | integer | Defaults to `0`. |
| `default_channel_id` | string? (Snowflake) | Channel selected on join; `"0"` clears the system channel. |
| `verification_level` | integer | `0`–`4` on update; response default `0`. |
| `default_message_notifications` | integer | `0`–`1` on update; response default `0`. |
| `max_reactions_per_message` | integer | `1`–`200` on update; response default `20`. |
| `created_at` | integer (ms) | Creation time. |

### Channel

`ChannelResponse` is defined in `src/api/schemas/servers.py` and returned by the [Channels API](api/channels.md); invite and attachment shapes come from `src/api/schemas/channels.py`.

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
| `id`, `server_id` | string (Snowflake) | Channel and owning server IDs. |
| `name` | string | `1`–`100` characters. |
| `channel_type` | string | See [Channel types](#channel-types). |
| `topic` | string? | At most `1024` characters. |
| `position` | integer | Default `0`. |
| `category_id` | string? (Snowflake) | Parent category, if any. |
| `nsfw` | boolean | Default `false`. |
| `slowmode_seconds` | integer | `0`–`21600` on create/update; response default `0`. |
| `read_receipts_enabled` | boolean | Default `true`. |
| `created_at` | integer (ms) | Creation time. |
| `recipient_id` | string? (Snowflake) | DM channels only. |
| `recipient` | object? | Public recipient profile (`UserPublicResponse`), DMs only. |

DM channels use `DMChannelResponse` with `channel_type: "dm"` plus `recipient_id`, `recipient` and `last_message_id`. Personal notes use `NotesChannelResponse` with `channel_type: "notes"`, `name: "Personal Notes"`, `last_message_id` and `last_message_at` (milliseconds).

#### Channel types

| Source | Accepted values |
| --- | --- |
| Core `ChannelType` enum (`src/core/servers/models.py`) | `text`, `voice`, `announcement`, `stage` |
| `ChannelCreateRequest` (`src/api/schemas/servers.py` and `src/api/schemas/channels.py`) | `text`, `voice`, `category` (the channels.py variant validates with `^(text|voice|category)$`) |
| DM / notes responses | `dm`, `group_dm` (internal), `notes` |

A channel points at its parent category with `category_id`; `category` is a create-request value rather than a member of the core `ChannelType` enum.

### Message

`MessageResponse` from `src/api/schemas/messages.py`; gateway `MESSAGE_CREATE` and `MESSAGE_UPDATE` use the same flat shape (see the [WebSocket guide](client-development/websocket.md#message-events)).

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
| `id`, `channel_id`, `author_id` | string (Snowflake) | Message, channel and author IDs. |
| `content` | string? | At most `4000` characters on send/edit. |
| `created_at` | integer (ms) | Creation time. |
| `edited_at` | integer? (ms) | Last edit time or `null`. |
| `deleted` | boolean | Renders a "deleted by user" tombstone. |
| `reply_to_id` | string? (Snowflake) | Reply target. |
| `attachments` | `AttachmentResponse[]` | At most `10` on send. |
| `embeds` | object[] | At most `10` on send. |
| `pinned` | boolean | Default `false`. |
| `status` | string? | `sent`, `delivered` or `read` for the current user. |
| `delivery_count`, `read_count` | integer | Delivery/read totals. |
| `read` | boolean | Whether the current user has read it. |
| `read_by` | `ReaderInfo[]` | Readers: `id`, `username`, `avatar_url`. |
| `author_username`, `author_avatar_url` | string? | Denormalized author display data. |
| `author_badges` | string[] | Author profile badges. |
| `mentions` | string[] | IDs of mentioned users. |
| `reactions` | object[] | Reaction objects. |
| `metadata`, `poll`, `poll_results` | object? | Extra metadata, attached poll and poll results. |

An `AttachmentResponse` carries `id` (Snowflake string), `filename`, `content_type`, `size` (bytes), `url` and an optional `hash` (hex digest). A moderation removal arrives as a `MESSAGE_UPDATE` with `deleted: true` or `metadata.automod_removed: true` — render the tombstone from those flags rather than from content.

### Role

`RoleResponse` from `src/api/schemas/servers.py`; server roles are also exposed through the [Servers API](api/servers.md).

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
| `color` | string? | `^#[0-9A-Fa-f]{6}$` on create/update; `null` when unset. |
| `position` | integer | Default `0`. |
| `permissions` | object | Map of permission name to boolean. |
| `hoist`, `mentionable` | boolean | Display separately / allow mention; default `false`. |
| `is_default` | boolean | `true` for the `@everyone` role. |

### Invite

`InviteResponse` from `src/api/schemas/servers.py` and `ChannelInviteResponse` from `src/api/schemas/channels.py`; see the [Servers API](api/servers.md) and [Channels API](api/channels.md).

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
| `code` | string | Human-readable invite code, not a Snowflake. |
| `server_id` | string (Snowflake) | Target server. |
| `channel_id`, `inviter_id` | string? (Snowflake) | Target channel / inviting user, if known. |
| `inviter` | object? | Public inviter profile, if resolved. |
| `uses` | integer | Times used; default `0`. |
| `max_uses` | integer | `0` means unlimited; at most `10000` on create, default `0`. |
| `max_age` | integer | Seconds; `0` means never expires. Channel invite creation defaults to `86400` and caps at `2592000` (30 days). |
| `temporary` | boolean | Grants temporary membership; default `false`. |
| `created_at`, `expires_at` | integer? (ms) | Creation / expiry time. |

### Webhook

`WebhookResponse` from `src/api/schemas/webhooks.py`; see the [Webhooks API](api/webhooks.md).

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
| `id`, `channel_id`, `server_id`, `creator_id` | string (Snowflake) | Webhook, channel, server and creator IDs. |
| `name` | string | `1`–`80` characters. |
| `avatar_url` | string? | Absolute `http(s)` URL or `null`. |
| `token`, `url` | string? | Returned only on create; treat `token` as a secret. |
| `require_signed_deliveries` | boolean | Reject executions without a valid Ed25519 signature; default `false`. |
| `created_at` | integer (ms) | Creation time. |

Execution accepts `content` (at most `2000` characters), `username` (at most `80`), `avatar_url`, up to `10` embeds and an optional `thread_id` (Snowflake string).

### Artifact

`ArtifactResponse` from `src/api/schemas/artifacts.py`, with enums from `src/core/artifacts/models.py`; see [Artifacts](features/artifacts.md).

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
| `author_id` | string (Snowflake) | Creating user; `author_username` / `author_avatar_url` are server-resolved. |
| `artifact_type` | string | One of the types below. |
| `title` | string | `1`–`500` characters. |
| `summary` | string? | At most `2000` characters. |
| `status` | string | `live`, `completed` or `archived`. |
| `recorded`, `has_transcript` | boolean | Flags; default `false`. |
| `payload` | object | Type-specific JSON, at most `1` MB when serialized. |
| `retention_policy` | any? | Per-artifact retention override. |
| `expires_at` | integer? (ms) | Expiry time. |
| `license_feature` | string? | License feature gate. |
| `created_at`, `updated_at` | integer (ms) | Creation / last-update times. |
| `rev` | integer | Monotonic revision for optimistic concurrency; default `0`. |
| `my_permissions` | object? | Server-computed `can_edit` / `can_view` for the requester. |

Updating may supply `rev` as an expected version; a mismatch is rejected with `409 Conflict` and the revision advances by one on success. Artifact types are `voice_call`, `whiteboard`, `upload`, `file`, `transcript`, `future`, `plexiscribe`, `plexiscript` and `sum`. A missing persisted type maps to `future`; an unknown string is rejected as schema drift.

## Enumerated string values

### Presence status

`PresenceStatus` in `src/api/schemas/presence.py`, accepted by the [Presence API](api/presence.md); see also [Gateway intents](websocket/intents.md).

| Value | Meaning |
| --- | --- |
| `online` | User is online. |
| `idle` | User is idle or away. |
| `dnd` | Do not disturb. |
| `invisible` | Appears offline to others; your own status still reports `invisible`. |
| `offline` | User is offline. |

### Relationship status

`RelationshipStatus` in `src/core/relationships/models.py`, returned by the [Relationships API](api/relationships.md).

| Value | Meaning |
| --- | --- |
| `none` | No relationship. |
| `friend` | Mutual friendship. |
| `pending_incoming` | Incoming friend request. |
| `pending_outgoing` | Outgoing friend request. |
| `blocked` | User is blocked. |

## Source references

Every claim above is drawn from committed sources:

- Snowflake generator and decoding: `src/utils/encryption/core/snowflake.py`
- Snowflake bounds, ID types and pagination params: `src/api/schemas/common.py`, `src/core/security/hardening/numbers.py`
- Timestamp helpers: `src/core/base.py`
- Users: `src/api/schemas/users.py`
- Servers, channels, roles and invites: `src/api/schemas/servers.py`, `src/core/servers/models.py`
- DM / notes channels and attachments: `src/api/schemas/channels.py`
- Messages and pagination route: `src/api/schemas/messages.py`, `src/api/routes/messages/messages_list.py`
- Webhooks: `src/api/schemas/webhooks.py`
- Artifacts: `src/api/schemas/artifacts.py`, `src/core/artifacts/models.py`
- Presence and relationships: `src/api/schemas/presence.py`, `src/api/schemas/relationships.py`, `src/core/relationships/models.py`
- Version strings: `src/api/schemas/version.py`, `src/utils/common_utils/utils/version/core.py`
- Gateway message payloads: `docs/client-development/websocket.md`
