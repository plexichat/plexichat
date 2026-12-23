# Messages API

Create, read, update and delete messages, and work with pins, reactions, threads, attachments, read receipts and typing indicators. Server channels and direct-message (DM) / group conversations are addressed through the same endpoints.

**Base URL**

`https://api.plexichat.com/api/v1`

For local development use `http://localhost:8000/api/v1`. Every path below is relative to that prefix.

## Authentication and authorization

Every endpoint in this document requires a token. Send it in the `Authorization` header:

```http
Authorization: Bearer YOUR_SESSION_TOKEN
```

The gateway also accepts `Bot <token>` for bot credentials on most routes. A missing, malformed or expired credential returns `401`. Some write endpoints (for example adding a reaction and `GET /users/@me/unread`) explicitly require a user token and reject bot credentials. Bot credentials are also confined to server-channel content: direct-message and group conversations (message list, single message, pins, search and ratchet keys) are user-token only, and a bot must carry the `messages.read` scope to read a server channel.

Beyond authentication, access is checked at two levels:

- **Server channels** — the caller must be able to view the channel (`channels.view`) and hold the relevant per-channel permission: `messages.read` to list/search, `messages.send` to post, `messages.manage` to moderate (for example deleting another member's message). A member who is timed out in the server cannot send or edit.
- **DM / group conversations** — access is by conversation participation. There is no separate channel permission.

The `channel_id` path parameter may be either a server channel id or the linked conversation id of a server channel. For single-message operations the URL channel must match the message's real conversation; a mismatch returns the same opaque `404` as a missing message, so the API cannot be used to probe for messages in channels you cannot see.

OAuth clients that need to read a user's messages request the privileged `messages.read` scope. See [OAuth scopes](../oauth-scopes.md) and [Authentication](authentication.md).

Error bodies use a consistent envelope:

```json
{ "error": { "code": 404, "message": "Message not found" } }
```

Some domain errors add fields (for example `violations`, `expected_edited_at`). See [Errors](../errors.md). Rate-limited requests return `429`; message sending has a dedicated route limit (10 requests per 5 seconds, burst 5 by default). See [Rate limits](../rate-limits.md).

## Pagination and identifiers

All IDs are Snowflake IDs serialized as decimal strings. Passing a malformed, zero or out-of-range id returns `400` (or `422` when Pydantic rejects the path parameter before the handler).

List endpoints use snowflake cursors rather than offsets:

- `before=<id>` returns messages **older** than the cursor (newest first).
- `after=<id>` returns messages **newer** than the cursor (oldest first).
- With neither cursor, the most recent messages are returned (newest first).

Soft-deleted messages are included in listings as tombstones (`deleted: true`, `content: ""`); clients decide how to render them.

## List messages

### `GET /channels/{channel_id}/messages`

Returns an array of `Message` objects. Works for server channels and DM/group conversations.

| Query parameter | Type | Required | Description |
|-----------------|------|----------|-------------|
| `limit` | integer | Optional | Page size, `1`–`100`; default `50`. |
| `before` | Snowflake ID | Optional | Return messages older than this id. |
| `after` | Snowflake ID | Optional | Return messages newer than this id. |

Responses are cached briefly (10s) and partitioned by credential; a live channel-view/participation check runs on every request, including cache hits.

**Responses:** `200` array of `Message`; `400` invalid channel/cursor id; `401` unauthenticated; `404` channel not found or not viewable; `500` internal error.

```bash
curl "http://localhost:8000/api/v1/channels/123456789012345678/messages?limit=25&before=234567890123456789" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

## Get a message

### `GET /channels/{channel_id}/messages/{message_id}`

Returns a single `Message`. The URL `channel_id` must match the message's actual channel (or its linked conversation id); otherwise `404`.

**Responses:** `200` `Message`; `400` invalid id; `401` unauthenticated; `403` access denied; `404` message not found; `500` internal error.

```bash
curl "http://localhost:8000/api/v1/channels/123456789012345678/messages/234567890123456789" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

## Send a message

### `POST /channels/{channel_id}/messages`

Creates a message in a server channel or DM/group conversation and broadcasts `MESSAGE_CREATE`.

**Request body** (`MessageCreateRequest`):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `content` | string | Optional | Message text, at most `4000` characters. |
| `reply_to_id` | Snowflake ID | Optional | Message being replied to. |
| `attachments` | array of `AttachmentRequest` | Optional | At most `10` attachments. |
| `embeds` | array of objects | Optional | At most `10` rich embeds. |
| `poll` | object (`PollInlineCreateRequest`) | Optional | Poll attached to the message; see [Polls](polls.md). |

At least one of `content`, `attachments`, `embeds` or `poll` must be present. When content is empty but another payload exists, the server substitutes a zero-width space so validation passes without visible text. Attachment `hash` values must be hex digests; attachment filename/content-type/URL lengths are bounded.

Server channels run synchronous auto-moderation before creation. A blocked keyword, regex, spam or invite rule prevents the message from being created or broadcast and returns `400`:

```json
{
  "error": {
    "code": "MESSAGE_BLOCKED",
    "message": "Message blocked by auto-moderation",
    "violations": ["keyword"]
  }
}
```

AI moderation runs asynchronously after broadcast and may replace the message with a moderation tombstone. Channel slowmode, server timeouts and DM spam protection are also enforced on this route.

**Responses:** `200` created `Message`; `400` empty message, invalid content/embeds, too many attachments/embeds, slowmode or `MESSAGE_BLOCKED`; `401` unauthenticated; `403` no `messages.send`, access denied or timed out; `404` channel not found; `500` internal error.

```bash
curl -X POST "http://localhost:8000/api/v1/channels/123456789012345678/messages" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "content": "Hello, world!", "reply_to_id": null }'
```

## Edit a message

### `PATCH /channels/{channel_id}/messages/{message_id}`

Edits the content of one of your own messages. The URL channel must match the message's channel. Edits are subject to the configured `messaging.edit_window_seconds`: when that value is positive, edits older than the window are rejected with `403` and code `EDIT_WINDOW_EXPIRED`; a value of `0` (the default) means no time limit. Conversation owners/admins and server users with `messages.manage` are exempt from the window. Timed-out members cannot edit.

**Request body** (`MessageUpdateRequest`):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `content` | string | Yes | New text, at most `4000` characters. |
| `expected_edited_at` | integer | Optional | Optimistic-concurrency token: the last revision you saw. A stale value returns `409`; omit it for last-write-wins. |

**Responses:** `200` updated `Message` (with a new `edited_at`); `400` invalid content or `MESSAGE_BLOCKED`; `401` unauthenticated; `403` not the author, timed out or `EDIT_WINDOW_EXPIRED`; `404` message not found; `409` `EDIT_CONFLICT`; `500` internal error.

A conflict body includes both revisions:

```json
{
  "error": {
    "code": "EDIT_CONFLICT",
    "message": "Message was modified by another request; refresh and retry",
    "expected_edited_at": 1704067200000,
    "actual_edited_at": 1704067201123
  }
}
```

```bash
curl -X PATCH "http://localhost:8000/api/v1/channels/123456789012345678/messages/234567890123456789" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "content": "Edited text", "expected_edited_at": 1704067200000 }'
```

## Delete a message

### `DELETE /channels/{channel_id}/messages/{message_id}`

Deletes a message. Allowed for the author, a conversation owner/admin, or a server moderator with `messages.manage`. The URL channel must match the message's real channel.

Deletion soft-deletes the row (a tombstone remains for refetches), removes it from the search index, cleans up thread links, and — when the message metadata contains a `poll_id` — closes the poll. Clients receive both `MESSAGE_DELETE` (remove from the view) and a `MESSAGE_UPDATE` tombstone (`deleted: true`, `content: ""`) so live and refetched views agree.

**Response:** `200` with `{"success": true, "message": null}`.
**Errors:** `400` invalid id; `401` unauthenticated; `403` not author and no `messages.manage`; `404` message not found; `500` internal error.

```bash
curl -X DELETE "http://localhost:8000/api/v1/channels/123456789012345678/messages/234567890123456789" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

## Bulk-delete messages

### `POST /channels/{channel_id}/messages/bulk-delete`

Deletes up to `100` messages in one channel. Only messages in the addressed channel that you are authorized to delete (author, conversation owner/admin, or `messages.manage` on the backing server channel) are removed; every other id is skipped. Connected clients receive `MESSAGE_DELETE_BULK`.

**Request body:** `{ "message_ids": ["234567890123456789", "345678901234567890"] }` — at most `100` ids. An empty array succeeds with no deletions.

**Response:** `200`. The `SuccessResponse` reflects the outcome:

| `success` | `message` | Meaning |
|-----------|-----------|---------|
| `true` | `null` | All requested messages deleted (or empty request). |
| `false` | `"No eligible messages were deleted"` | Nothing was eligible. |
| `false` | `"Deleted N of M messages; the rest were not eligible"` | Partial deletion. |

**Errors:** `400` invalid channel/message id or more than `100` ids; `401` unauthenticated; `403` access denied or missing `messages.manage`; `404` message not found; `500` internal error.

```bash
curl -X POST "http://localhost:8000/api/v1/channels/123456789012345678/messages/bulk-delete" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{ "message_ids": ["234567890123456789", "345678901234567890"] }'
```

## Search messages

### `GET /channels/{channel_id}/messages/search`

Full-text search within a single channel. For server channels the caller needs `messages.read` on that channel; for DMs the caller must be a participant. Results are credential-scoped and cached briefly (60s), with a live access check on every request.

| Query parameter | Type | Required | Description |
|-----------------|------|----------|-------------|
| `content` | string | Yes | Search term, at most `200` characters. |
| `limit` | integer | Optional | `1`–`100`; default `25`. |

**Responses:** `200` array of `Message`; `400` invalid channel id; `401` unauthenticated; `404` channel not found or no read access; `500` internal error.

```bash
curl "http://localhost:8000/api/v1/channels/123456789012345678/messages/search?content=hello&limit=25" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

For cross-channel and resource-wide search see [Search](search.md).

## Pinned messages

Pinning requires conversation participation and channel-view access; pinning another member's message is recorded in the audit trail. The pinned list is bounded and cached for 120s with a live access check per request.

### `GET /channels/{channel_id}/pins`

Returns an array of `Message` objects (most recently pinned first).

| Query parameter | Type | Required | Description |
|-----------------|------|----------|-------------|
| `limit` | integer | Optional | `1`–`200`; default `100`. |

### `PUT /channels/{channel_id}/pins/{message_id}`

Pins a message and broadcasts a `MESSAGE_UPDATE` with `pinned: true` plus a channel pins update. Returns `200` `{"success": true, "message": null}`. `400` if the conversation pin quota (default `50`) is reached (`"Pin limit reached"`); `403` access denied; `404` message not found or channel mismatch.

### `DELETE /channels/{channel_id}/pins/{message_id}`

Unpins a message. Returns `200` `{"success": true, "message": null}`. `400` if the message is not pinned (`"Message is not pinned"`); `403` access denied; `404` message not found or channel mismatch.

```bash
curl -X PUT "http://localhost:8000/api/v1/channels/123456789012345678/pins/234567890123456789" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

## Reactions

Reaction routes live alongside messages and are documented in full in [Reactions](reactions.md). A summary:

| Method | Path | Description |
|--------|------|-------------|
| `PUT` | `/channels/{channel_id}/messages/{message_id}/reactions/{emoji}` | Add your reaction. |
| `DELETE` | `/channels/{channel_id}/messages/{message_id}/reactions/{emoji}` | Remove your own reaction. |
| `DELETE` | `/channels/{channel_id}/messages/{message_id}/reactions/{emoji}/all` | Moderator: remove all reactions of one emoji. |
| `DELETE` | `/channels/{channel_id}/messages/{message_id}/reactions` | Moderator: clear all reactions. |
| `GET` | `/channels/{channel_id}/messages/{message_id}/reactions/{emoji}` | List users who reacted (`limit` `1`–`100`, default `50`, `after` cursor). |
| `GET` | `/channels/{channel_id}/messages/{message_id}/reactions` | List reactions on the message. |

The emoji is a URL path segment and is validated/normalized; an invalid value returns `400`. Write routes require a user token, channel-view access, and are rate limited (`429` on abuse, `503` when the reactions module is unavailable).

## Threads

Threads are exposed directly under the API prefix. Creating a thread can start from a channel or from an existing message; a thread message body is `{ "content": "<1–2000 chars>" }`.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/channels/{channel_id}/threads` | List active threads in a channel. |
| `POST` | `/channels/{channel_id}/threads` | Create a thread (`name`, `thread_type`, `auto_archive_duration`, optional `parent_message_id`). |
| `GET` | `/threads/{thread_id}` | Get a thread. |
| `PATCH` | `/threads/{thread_id}` | Update a thread. |
| `DELETE` | `/threads/{thread_id}` | Delete a thread. |
| `POST` | `/threads/{thread_id}/join` | Join a thread. |
| `POST` | `/threads/{thread_id}/leave` | Leave a thread. |
| `GET` | `/threads/{thread_id}/members` | List thread members. |
| `POST` / `DELETE` | `/threads/{thread_id}/members/{user_id}` | Add / remove a member. |
| `POST` | `/threads/{thread_id}/archive` · `/unarchive` · `/lock` · `/unlock` | Change thread state. |
| `GET` | `/channels/{channel_id}/threads/archived` | List archived threads. |
| `GET` | `/users/@me/threads` | List threads you belong to. |
| `GET` | `/threads/{thread_id}/messages` | Get thread messages (`limit` `1`–`100`, default `50`; `before_id`/`after_id` cursors). |
| `POST` | `/threads/{thread_id}/messages` | Send a message to a thread. |

Thread creation, membership and state changes emit `THREAD_CREATE` / `THREAD_UPDATE` / `THREAD_DELETE` gateway events. See [Channels](channels.md) and [WebSocket events](../websocket/events.md).

## Attachments

Upload a file first, then include the returned reference in a message's `attachments` array:

```bash
curl -X POST "http://localhost:8000/api/v1/channels/123456789012345678/attachments" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -F "file=@./image.png"
```

`POST /channels/{channel_id}/attachments` is a multipart upload that requires `messages.send` on a server channel (or participation in a DM). It returns an `AttachmentUploadResponse` with `id`, `filename`, `size`, `content_type`, `url`, `hash` and optional `thumbnails`. Invalid or oversized files return `400`/`413`; missing permission returns `403`. See [Media](media.md).

To attach an existing file when sending a message, include `AttachmentRequest` objects:

```json
{
  "content": "See attached",
  "attachments": [
    {
      "filename": "image.png",
      "content_type": "image/png",
      "size": 12345,
      "url": "https://cdn.example.com/attachments/image.png",
      "hash": "abc123..."
    }
  ]
}
```

`hash` is optional; `metadata` is optional. Attachment URLs in responses are signed for the requesting viewer.

## Read receipts

### `POST /channels/{channel_id}/messages/ack`

Marks messages as read. With `message_id`, marks everything up to and including that snowflake; without it, marks the whole channel. Also marks channel notifications read and broadcasts `MESSAGE_ACK` (except to the actor and blocked users). Voice and stage channels return `messages_marked: 0`.

| Query parameter | Type | Required | Description |
|-----------------|------|----------|-------------|
| `message_id` | Snowflake ID | Optional | Mark as read up to this message. |

**Response:** `200` `{ "success": true, "messages_marked": 15 }`.

### `GET /channels/{channel_id}/messages/unread`

**Response:** `200` `{ "channel_id": "123456789012345678", "unread_count": 5 }`.

### `GET /channels/{channel_id}/messages/last-read`

**Response:** `200` `{ "channel_id": "...", "last_read_message_id": "..." | null, "last_read_at": 1704067200 | null }`.

### `POST /channels/{channel_id}/messages/mark-unread`

**Body:** optional `{ "message_id": "..." }` — mark unread from that message onward.
**Response:** `200` `{ "success": true, "unread_count": 3 }`.

### `GET /users/@me/unread`

Unread counts for all conversations, keyed by conversation id; cached for 10s. Requires a user token.
**Response:** `200` `{ "unread_counts": { "123456789012345678": 5 } }`.

### `POST /channels/ack/bulk`

Body is a map of channel id to optional read cursor: `{ "123": "456", "789": null }`. At most `100` channels and a `32 KiB` body cap. Broadcasts `MESSAGE_ACK` per changed channel. **Response:** `200` `{"success": true, "message": null}`; `400` if more than `100` channels; `413` if the body is too large.

### `POST /servers/{server_id}/messages/read-all`

Marks every channel in a server as read. **Response:** `200` `{ "success": true, "channels_marked": 8 }`.

## Typing indicator

### `POST /channels/{channel_id}/typing`

Broadcasts a `TYPING_START` event to the other participants/viewers of the channel and starts the server-side typing state. Voice and stage channels silently return success without a broadcast. **Response:** `200` `{"success": true, "message": null}`.

```bash
curl -X POST "http://localhost:8000/api/v1/channels/123456789012345678/typing" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

## Transcript export

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/channels/{channel_id}/messages/export` | Request an export. Body: `format` (`json`, `csv`, `txt`, `html`; default `json`), optional ISO 8601 `from_date`/`to_date` and `timezone` (default `UTC`). |
| `GET` | `/channels/{channel_id}/messages/export/{export_id}` | Poll export status (`pending`, `generating`, `ready`, `failed`). Ownership enforced; others get `404`. |
| `GET` | `/channels/{channel_id}/messages/export/{export_id}/download` | Download a ready export before `expires_at`. |

Status responses contain `export_id`, `status`, `message_count`, optional `file_url`, `expires_at` and `error`.

## Message object

```json
{
  "id": "123456789012345678",
  "channel_id": "123456789012345678",
  "author_id": "123456789012345678",
  "author_username": "johndoe",
  "author_avatar_url": "https://cdn.example.com/avatars/123.png",
  "author_badges": ["staff"],
  "content": "Hello, world!",
  "created_at": 1704067200000,
  "edited_at": null,
  "deleted": false,
  "reply_to_id": null,
  "attachments": [],
  "embeds": [],
  "pinned": false,
  "status": "read",
  "delivery_count": 15,
  "read_count": 5,
  "read": true,
  "read_by": [
    { "id": "234567890123456789", "username": "janedoe", "avatar_url": "https://cdn.example.com/avatars/456.png" }
  ],
  "mentions": [],
  "reactions": [],
  "metadata": null,
  "poll": null,
  "poll_results": null
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Message Snowflake ID. |
| `channel_id` | string | Channel/conversation Snowflake ID. |
| `author_id` | string | Author user ID. |
| `author_username` | string or null | Author username. |
| `author_avatar_url` | string or null | Author avatar URL. |
| `author_badges` | array of strings | Author profile badges. |
| `content` | string or null | Message text; `""` on tombstones. |
| `created_at` | integer | Creation timestamp (epoch milliseconds). |
| `edited_at` | integer or null | Last edit timestamp, or `null`. |
| `deleted` | boolean | `true` means render a tombstone. |
| `reply_to_id` | string or null | Reply target id. |
| `attachments` | array of `AttachmentResponse` | File attachments with viewer-signed URLs. |
| `embeds` | array of objects | Rich embeds. |
| `pinned` | boolean | Whether the message is pinned. |
| `status` | string or null | `sent`, `delivered` or `read` for the current user. |
| `delivery_count` | integer | Number of recipients. |
| `read_count` | integer | Number of readers. |
| `read` | boolean | Whether the current user has read it. |
| `read_by` | array of `ReaderInfo` | Readers (`id`, `username`, `avatar_url`); populated only for messages you authored. |
| `mentions` | array of strings | IDs of @mentioned users. |
| `reactions` | array of `ReactionResponse` | Reactions on the message. |
| `metadata` | object or null | Extra metadata (for example `poll_id`). |
| `poll` | `PollResponse` or null | Attached poll. |
| `poll_results` | `PollResultsResponse` or null | Results and your vote, scoped to the viewer. |

## Attachment object

```json
{
  "id": "123456789012345678",
  "filename": "image.png",
  "content_type": "image/png",
  "size": 12345,
  "url": "https://cdn.example.com/attachments/image.png",
  "hash": "abc123..."
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Attachment Snowflake ID. |
| `filename` | string | Original filename. |
| `content_type` | string | MIME type. |
| `size` | integer | Size in bytes. |
| `url` | string | Download URL (signed for the viewer). |
| `hash` | string or null | SHA-256 digest used for content reporting. |

## Related endpoints

- [Channels](channels.md)
- [Reactions](reactions.md)
- [Polls](polls.md)
- [Search](search.md)
- [Media](media.md)
- [WebSocket events](../websocket/events.md)
- [Rate limits](../rate-limits.md)
