# Channels API

Channels are the conversation containers inside a server. This reference
covers the channel HTTP endpoints: listing and creating channels, reading,
updating and deleting a channel, invites, attachments, webhook listing,
thread entry points, and encrypted ratchet state. Message operations are
documented in [Messages](messages.md); servers, members and roles are
documented in [Servers](servers.md).

Paths below are relative to the API prefix, which defaults to `/api/v1`
(the full base URL is `https://api.plexichat.com/api/v1`; use
`http://localhost:8000/api/v1` for local development). Every endpoint
requires `Authorization: Bearer <token>`. See [Authentication](authentication.md).

## Authentication, scopes, and permissions

* There are **no `channels.*` OAuth scopes**. The defined scopes are
  `identify`, `email`, `guilds`, `guilds.join`, `guilds.members.read`, `bot`,
  `applications.commands`, `applications.commands.update`, `messages.read`
  and `webhook.incoming`. The ones most relevant here are `guilds` (know
  which servers you are in), `guilds.join` (join a server on your behalf),
  `messages.read` and `webhook.incoming`. See [OAuth scopes](../oauth-scopes.md)
  and the [OAuth integration guide](../client-development/oauth-integration.md).
* Authorization inside a server uses permission keys rather than OAuth
  scopes. Reads are filtered by `channels.view`, writes by the server-scoped
  `channels.manage`, posting by `messages.send`, and invite creation by
  `invites.create`. `administrator` grants full access. See
  [Permissions](../end-user/permissions.md) and
  [Servers](servers.md) for `GET /servers/{server_id}/permissions`.
* Per-channel role and member overrides exist in the core permission model.
  An override's `allow` and `deny` maps grant or revoke channel-scoped
  permissions such as `channels.view`, `messages.read` and `messages.send`.
  `channels.manage` is checked at **server scope** on create, update, delete
  and override writes, so an override on one channel cannot authorize
  editing that channel. There is no HTTP endpoint for overrides in this API.
* Channel reads re-check membership/participation and view access on every
  request before consulting their short-lived caches, so a kick, ban, role
  downgrade or group-DM removal does not keep serving a warm channel body.
* Creating, updating and deleting a channel are bound to a human account;
  bot tokens are rejected with `403` on those mutations.

## Channel resource

```json
{
  "id": "123456789012345678",
  "server_id": "234567890123456789",
  "name": "general",
  "channel_type": "text",
  "topic": "General discussion",
  "position": 0,
  "category_id": null,
  "nsfw": false,
  "slowmode_seconds": 0,
  "read_receipts_enabled": true,
  "created_at": 1704067200,
  "recipient_id": null,
  "recipient": null
}
```

All snowflake IDs are serialized as decimal strings; a JavaScript `Number`
cannot represent a 64-bit ID exactly.

| Field | Type | Description |
| --- | --- | --- |
| `id` | string | Snowflake ID of the channel. |
| `server_id` | string | ID of the parent server. |
| `name` | string | Channel name, 1–100 characters, with control/UI-unsafe characters rejected. |
| `channel_type` | string | `text`, `voice`, `announcement`, `stage`, or a conversation type (`dm`, `group_dm`, `notes`). Unknown values are normalized to `text`. |
| `topic` | string or null | Channel topic, at most 1024 characters. |
| `position` | integer | Display position; new channels take the next slot after the highest existing position. |
| `category_id` | string or null | Parent category ID, when the channel is grouped under a category. |
| `nsfw` | boolean | Whether the channel is marked NSFW. Defaults to `false` on creation. |
| `slowmode_seconds` | integer | Per-user send delay, `0`–`21600` seconds. Defaults to `0`. |
| `read_receipts_enabled` | boolean | Whether read receipts are tracked here. Defaults to `true`. |
| `created_at` | integer | Unix timestamp supplied by the server when the channel was created. |
| `recipient_id` | string or null | DM only: ID of the other participant. |
| `recipient` | object or null | DM only: public profile of the recipient (`id` and `username`). |

### Channel types

| Type | Description |
| --- | --- |
| `text` | Text channel with a backing conversation for messages. |
| `voice` | Voice channel for audio communication. |
| `announcement` | Announcement channel with a backing conversation for broadcast messages. |
| `stage` | Stage channel for moderated audio events. |

Categories are a separate resource (`ChannelCategory`, stored in
`srv_categories`) and are **not** a `ChannelType`. Group a channel by passing
an existing `category_id` from the same server; the channel routes do not
create or delete categories. `POST /servers/{server_id}/channels` resolves
`channel_type` against the four values above; an unrecognized value falls
back to `text`. DM, group-DM and personal-notes conversations can be fetched
by ID through `GET /channels/{channel_id}` and come back with a conversation
type and, where resolvable, recipient fields. They are not created by the
channel routes.

### Slowmode

`0` disables slowmode; `1`–`21600` seconds (up to six hours) sets the delay
between messages from one user. It is enforced on the message send path.
Users holding `messages.bypass_slowmode`, `messages.manage`,
`channels.manage` or `administrator` are not delayed. Slowmode can be set at
channel creation, with `PATCH /channels/{channel_id}`, or through the
dedicated endpoints described in [Slowmode endpoints](#slowmode-endpoints).

Clients normally offer these presets: Off (`0`), 5s, 10s, 30s, 1m, 5m, 15m
and 1h. Presets are only suggestions: any whole number of seconds in
`0`–`21600` is accepted, and the same list is exposed to server code as
`src/core/servers/slowmode.py`.

## List channels in a server

```
GET /api/v1/servers/{server_id}/channels
```

Requires membership in the server. Only channels for which you have
`channels.view` are returned, ordered by `position`.

```bash
curl https://api.plexichat.com/api/v1/servers/234567890123456789/channels \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK` with an array of channel resources.

| Status | Description |
| --- | --- |
| `400` | Invalid server ID. |
| `401` | Not authenticated. |
| `403` | Not a member of the server. |
| `404` | Server not found. |
| `500` | Internal server error. |

## Create a channel

```
POST /api/v1/servers/{server_id}/channels
```

Requires `channels.manage` at server scope and a human user token.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `name` | string | Yes | — | Channel name, 1–100 characters. |
| `channel_type` | string | No | `text` | `text`, `voice`, `announcement` or `stage`; unknown values fall back to `text`. |
| `topic` | string | No | `null` | Topic, at most 1024 characters. |
| `category_id` | string | No | `null` | ID of a category in the same server. |
| `nsfw` | boolean | No | `false` | Mark the channel NSFW. |
| `slowmode_seconds` | integer | No | `0` | Delay in seconds, `0`–`21600`. |
| `read_receipts_enabled` | boolean | No | `true` | Track read receipts. |

```bash
curl -X POST https://api.plexichat.com/api/v1/servers/234567890123456789/channels \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "support",
    "channel_type": "text",
    "topic": "Customer support",
    "slowmode_seconds": 5
  }'
```

`200 OK` with the new channel resource. The server invalidates its channel
caches and broadcasts a `CHANNEL_CREATE` event to the server's members.

| Status | Description |
| --- | --- |
| `400` | Invalid server ID or channel data. |
| `401` | Not authenticated. |
| `403` | Missing `channels.manage` permission, or a bot token was used. |
| `404` | Server or category not found. |
| `500` | Internal server error. |

## Get a channel

```
GET /api/v1/channels/{channel_id}
```

Accepts a server channel ID or the ID of a DM/group-DM conversation you
participate in. You must have access to the channel (server membership plus
`channels.view`, or conversation participation).

```bash
curl https://api.plexichat.com/api/v1/channels/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK` with a channel resource.

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID format. |
| `401` | Not authenticated. |
| `403` | The channel exists but you cannot view it. |
| `404` | Channel does not exist. |
| `500` | Internal server error. |

## Update a channel

```
PATCH /api/v1/channels/{channel_id}
```

Requires server-scoped `channels.manage` and a human user token. Only the
fields below are accepted; `channel_type` and `category_id` cannot be
changed here.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | No | New name, 1–100 characters. |
| `topic` | string | No | New topic, at most 1024 characters. |
| `position` | integer | No | New position, `>= 0`. |
| `nsfw` | boolean | No | NSFW flag. |
| `slowmode_seconds` | integer | No | `0`–`21600` seconds. |
| `read_receipts_enabled` | boolean | No | Whether to track read receipts. |

```bash
curl -X PATCH https://api.plexichat.com/api/v1/channels/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "updated-channel", "topic": "New topic", "slowmode_seconds": 5}'
```

`200 OK` with the updated channel resource. A `CHANNEL_UPDATE` event is
broadcast to viewers of the channel.

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID or request body. |
| `401` | Not authenticated. |
| `403` | Missing `channels.manage` permission, or a bot token was used. |
| `404` | Channel does not exist. |
| `500` | Internal server error. |

## Delete a channel

```
DELETE /api/v1/channels/{channel_id}
```

Requires server-scoped `channels.manage` and a human user token. Deleting a
channel removes its permission overrides and broadcasts `CHANNEL_DELETE` to
its pre-deletion viewers.

```bash
curl -X DELETE https://api.plexichat.com/api/v1/channels/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK`:

```json
{ "success": true }
```

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID. |
| `401` | Not authenticated. |
| `403` | Missing `channels.manage` permission, or a bot token was used. |
| `404` | Channel does not exist. |
| `500` | Internal server error. |

## Invites

An invite is a bearer credential addressed by a short code. Codes match
`[A-Za-z0-9_-]{1,64}`.

### Create a channel invite

```
POST /api/v1/channels/{channel_id}/invites
```

Requires `invites.create` in the channel. Invite creation is rate limited per
user.

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `max_age` | integer | No | `86400` | Lifetime in seconds, `0`–`2592000` (30 days); `0` = never expires. |
| `max_uses` | integer | No | `0` | Maximum redemptions, `0`–`10000`; `0` = unlimited. |
| `temporary` | boolean | No | `false` | Whether the invite grants temporary membership. |

```bash
curl -X POST https://api.plexichat.com/api/v1/channels/123456789012345678/invites \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"max_age": 3600, "max_uses": 10}'
```

`200 OK`:

```json
{
  "code": "abc123",
  "channel_id": "123456789012345678",
  "server_id": "234567890123456789",
  "max_age": 3600,
  "max_uses": 10,
  "temporary": false,
  "uses": 0,
  "created_at": 1704067200000
}
```

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID or invite parameters. |
| `401` | Not authenticated. |
| `403` | Missing `invites.create` permission or no access to the channel. |
| `404` | Channel not found. |
| `500` | Internal server error. |

### Get invite information

```
GET /api/v1/channels/invites/{invite_code}
```

Returns metadata without joining the server. The server name is only
populated for members of that server. Expired and fully used invites return
`404` rather than leaking metadata.

```bash
curl https://api.plexichat.com/api/v1/channels/invites/abc123 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK`:

```json
{
  "code": "abc123",
  "server_id": "234567890123456789",
  "server_name": "My Server",
  "channel_id": "123456789012345678",
  "inviter_id": "345678901234567890",
  "uses": 5,
  "max_uses": 100,
  "expires_at": 1704153600000
}
```

`expires_at` is an epoch-millisecond timestamp (or `null`).

| Status | Description |
| --- | --- |
| `400` | Invalid invite code. |
| `401` | Not authenticated. |
| `404` | Invite does not exist, is expired, or has reached its use limit. |
| `500` | Internal server error. |

### Join a server via invite

```
POST /api/v1/channels/invites/{invite_code}
```

Redemption spends a bounded guessing budget **before** the code is looked
up: by default 10 attempts per 60 seconds for each canonical client IP/user
and a global ceiling of 600 per 60 seconds. These limits are configurable
under `[invites]` (`redeem_guess_max`, `redeem_guess_window_seconds`,
`redeem_guess_global_max`). Limiter failures fail closed. The invite is also
rejected if the issuer no longer holds `invites.create`.

```bash
curl -X POST https://api.plexichat.com/api/v1/channels/invites/abc123 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK`:

```json
{ "success": true, "server_id": "234567890123456789" }
```

`GUILD_CREATE` and `GUILD_MEMBER_ADD` events are dispatched asynchronously;
event-delivery failures do not fail the request.

| Status | Description |
| --- | --- |
| `400` | Invalid invite code. |
| `401` | Not authenticated. |
| `403` | Banned from the server. |
| `404` | Invite does not exist, is expired, exhausted, or no longer authorized. |
| `409` | Already a member of the server. |
| `429` | Too many invite redemption attempts. |
| `500` | Internal server error. |

### Delete an invite

```
DELETE /api/v1/channels/invites/{invite_code}
```

Requires authority to manage the server's invites; permission failures map
to `403`. An `INVITE_DELETE` event is emitted for the invite's server.

```bash
curl -X DELETE https://api.plexichat.com/api/v1/channels/invites/abc123 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK`:

```json
{ "success": true }
```

| Status | Description |
| --- | --- |
| `400` | Invalid invite code. |
| `401` | Not authenticated. |
| `403` | Missing permission to delete the invite. |
| `404` | Invite does not exist. |
| `500` | Internal server error. |

All invites of a server can be listed with
`GET /servers/{server_id}/invites`; see [Servers](servers.md).

## Members

Server membership is managed by the servers API, not by the channels API:

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/servers/{server_id}/members` | Page through members with `limit` (1–200, default 100) and the `after` user-ID cursor; the response includes `has_more`. |
| `PATCH` | `/api/v1/servers/{server_id}/members/{member_id}` | Update nickname, mute/deafen or timeout. |
| `DELETE` | `/api/v1/servers/{server_id}/members/{member_id}` | Kick a member. |
| `PUT` / `DELETE` | `/api/v1/servers/{server_id}/members/{member_id}/roles/{role_id}` | Assign or remove a role. |

See [Servers](servers.md) for request bodies and permissions. Thread
membership uses its own endpoints under `/threads/{thread_id}/members`,
listed in the next section.

## Threads

Threads hang off a channel but are implemented by a separate router. The
two channel-scoped entry points are:

```
GET  /api/v1/channels/{channel_id}/threads
POST /api/v1/channels/{channel_id}/threads
GET  /api/v1/channels/{channel_id}/threads/archived
```

Creating a thread takes:

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `name` | string | Yes | — | Thread name, 1–100 characters. |
| `thread_type` | string | No | `public` | `public`, `private` or `announcement`. |
| `auto_archive_duration` | integer | No | `1440` | Minutes, `60`–`10080` (60, 1440, 4320 or 10080). |
| `parent_message_id` | string | No | `null` | Message to start the thread from; must belong to the channel. |

```bash
curl -X POST https://api.plexichat.com/api/v1/channels/123456789012345678/threads \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "Bug reports", "thread_type": "public", "auto_archive_duration": 1440}'
```

`200 OK` with a thread resource: `id`, `channel_id`, `server_id`, `owner_id`,
`name`, `thread_type`, `state`, `parent_message_id`,
`auto_archive_duration`, `message_count`, `member_count`, `created_at`,
`archived_at`, `last_message_at` and `locked`.

Thread lifecycle and membership endpoints:

| Method | Path | Description |
| --- | --- | --- |
| `GET` / `PATCH` / `DELETE` | `/api/v1/threads/{thread_id}` | Read, rename/reconfigure, or delete a thread. |
| `POST` | `/api/v1/threads/{thread_id}/join` · `/leave` | Join or leave a thread. |
| `GET` | `/api/v1/threads/{thread_id}/members` | List thread members. |
| `POST` / `DELETE` | `/api/v1/threads/{thread_id}/members/{user_id}` | Add or remove a member. |
| `POST` | `/api/v1/threads/{thread_id}/archive` · `/unarchive` | Change archive state. |
| `POST` | `/api/v1/threads/{thread_id}/lock` · `/unlock` | Change locked state. |
| `GET` | `/api/v1/threads/{thread_id}/messages` | Page messages with `limit` (1–100, default 50) and `before_id` / `after_id` snowflake cursors. |
| `POST` | `/api/v1/threads/{thread_id}/messages` | Send a message to the thread. |
| `GET` | `/api/v1/users/@me/threads` | List your threads. |

Creating public threads uses `threads.create_public` (granted to `@everyone`
by default); private threads need `threads.create_private`; archiving,
locking and deleting need `threads.manage`.

## Webhooks

### List channel webhooks

```
GET /api/v1/channels/{channel_id}/webhooks
```

Requires access to the channel (server channel view or conversation
participation). Webhook listing is paginated and sortable:

| Query parameter | Description |
| --- | --- |
| `limit` | Page size, 1–200, default 100. |
| `offset` | Zero-based offset, 0–100000, default 0. |
| `sort` | One of `created_at`, `name`, `id`. |
| `order` | `asc` or `desc`. |

```bash
curl "https://api.plexichat.com/api/v1/channels/123456789012345678/webhooks?limit=25&sort=created_at&order=desc" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

`200 OK` with an array of webhooks:

```json
[
  {
    "id": "123456789012345678",
    "channel_id": "123456789012345678",
    "server_id": "234567890123456789",
    "creator_id": "345678901234567890",
    "name": "My Webhook",
    "avatar_url": "https://cdn.example.com/avatars/webhook.png",
    "created_at": 1704067200
  }
]
```

Names are bounded and unsafe stored values are HTML-escaped; avatar URLs are
returned only when they use HTTP(S). Creating and managing webhooks is
covered in [Webhooks](webhooks.md).

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID or pagination/sort parameter. |
| `401` | Not authenticated. |
| `403` | No access to the channel. |
| `404` | Channel does not exist. |
| `500` | Internal server error. |

## Attachments

### Upload an attachment

```
POST /api/v1/channels/{channel_id}/attachments
Content-Type: multipart/form-data
```

Requires access to the channel and `messages.send` on the backing server
channel (participation is enough for a DM/group DM). A server channel's
linked conversation ID is accepted as an address alias, but it does not
bypass the `messages.send` check. The account's upload limit is enforced
server-side before the body is spooled: it comes from the user's tier when
configured, otherwise from `media.size_limits.other` with a 10 MiB default.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `file` | file | Yes | File to upload. |

```bash
curl -X POST https://api.plexichat.com/api/v1/channels/123456789012345678/attachments \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -F "file=@image.png"
```

`200 OK`:

```json
{
  "id": "abc123def456",
  "filename": "image.png",
  "size": 12345,
  "content_type": "image/png",
  "url": "/api/v1/media/attachments/abc123def456",
  "hash": "e3b0c44298fc1c149afbf4c8996fb924...",
  "thumbnails": {
    "small": "/api/v1/media/attachments/abc123def456/thumb_small"
  }
}
```

`hash` is a checksum for content reporting and `thumbnails` is `null` when
no thumbnails are generated. See [Media](media.md) for retrieval.

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID, unsupported file type, or file rejected by the security scan. |
| `401` | Not authenticated. |
| `403` | No access to the channel or missing `messages.send`. |
| `404` | Channel does not exist. |
| `413` | File exceeds the account tier limit or the storage quota. |
| `500` | Internal server error. |

## Slowmode endpoints

A dedicated pair of endpoints uses milliseconds on input and whole seconds
on output:

```
GET /api/v1/features/channels/{channel_id}/slowmode
PUT /api/v1/features/channels/{channel_id}/slowmode
```

`PUT` requires server-scoped `channels.manage` or `administrator` and a human
user token. Its body is `{"interval_ms": <milliseconds>}`; values are floored
to whole seconds and must be at most 21600 seconds. `GET` requires channel
view access.

```bash
curl -X PUT https://api.plexichat.com/api/v1/features/channels/123456789012345678/slowmode \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"interval_ms": 5000}'
```

`200 OK`:

```json
{ "success": true, "channel_id": "123456789012345678", "slowmode_seconds": 5 }
```

Thread slowmode uses the analogous `/api/v1/features/threads/{thread_id}/slowmode`
endpoints, gated by thread management/view access.

## Ratchet state

Server-managed encryption ratchets can be inspected for a channel you can
still view. The active interval endpoint is always available; `enabled`
reflects the `channel_ratchet_encryption` license feature (a missing licence
means `false`).

```
GET /api/v1/channels/{channel_id}/ratchet
GET /api/v1/channels/{channel_id}/ratchet/intervals
```

The active response is `200 OK`:

```json
{
  "channel_id": "123456789012345678",
  "interval": {
    "interval_id": "1",
    "start_message_id": "100",
    "end_message_id": "200",
    "start_key": "<base64-wrapped key>",
    "context_tag": "<HKDF context>",
    "nonce_bytes": 12,
    "key_bytes": 32
  },
  "enabled": true
}
```

`interval` is `null` when the channel has no active interval. The intervals
endpoint returns the same snapshot shape in an `intervals` array and accepts
`limit` (1–200, default 100), `offset` (0–100000),
`sort` (`interval_id`, `start_message_id`, `end_message_id`, `created_at`)
and `order` (`asc`/`desc`). Access is re-checked against the live channel
and its parent server on every request.

| Status | Description |
| --- | --- |
| `400` | Invalid channel ID or pagination/sort parameter. |
| `401` | Not authenticated. |
| `403` | You cannot view this channel. |
| `404` | Channel not found or its server no longer exists. |
| `500` | Internal server error. |

## Pagination and validation

| Endpoint family | Paging |
| --- | --- |
| Channel webhooks, ratchet intervals | `limit` 1–200 (default 100), `offset` 0–100000 (default 0), optional `sort`/`order`. |
| Server member list | `limit` 1–200 (default 100), `after` snowflake cursor, `has_more` in the response. |
| Thread messages | `limit` 1–100 (default 50), `before_id` / `after_id` snowflake cursors. |
| Channel list, server invites, thread list | Unpaginated arrays. |

Invalid IDs, cursors, page sizes, sort keys or orders are rejected with
`400` before any storage lookup. Snowflake IDs must be positive integers
within the 64-bit range.

## Errors

Errors use the standard FastAPI envelope with a stable error code and
message:

```json
{ "detail": { "error": { "code": 403, "message": "Channel access denied" } } }
```

`400` means malformed input, `401` missing or invalid authentication, `403`
an authorization failure (including a bot token on a human-only mutation),
`404` a missing or inaccessible resource, `409` a conflict such as already
being a member, `413` an upload limit, and `429` a rate limit. `500` means an
internal error; `503` can be returned when an optional backing module is not
available.

## Related endpoints

* [Messages](messages.md) — send, list, edit and delete messages.
* [Servers](servers.md) — server channels, members, roles and invites.
* [Webhooks](webhooks.md) — create and manage webhooks.
* [Media](media.md) — uploaded asset retrieval.
* [Authentication](authentication.md) — bearer tokens and sessions.
* [Websocket events](../websocket/events.md) — gateway events such as
  `CHANNEL_CREATE`, `CHANNEL_UPDATE`, `CHANNEL_DELETE` and `INVITE_CREATE`.
