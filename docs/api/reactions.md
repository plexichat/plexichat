# Reactions API

Add, remove, moderate and read emoji reactions on messages. Reactions work the same way in server channels and in DM / group conversations; the difference is which permission gates apply.

**Base URL**

`https://api.plexichat.com/api/v1`

For local development use `http://localhost:8000/api/v1`. Every path below is relative to that prefix.

Every endpoint requires a token:

```http
Authorization: Bearer YOUR_SESSION_TOKEN
```

A missing, malformed or expired credential returns `401`. The mutating endpoints (add, remove and both moderator wipes) additionally require a **user** token: bot credentials are rejected before any quota is spent, because a bot token's owner is the principal that would otherwise be charged and attributed in the audit trail. See [Authentication](authentication.md).

## Contents

- [Authorization scopes](#authorization-scopes)
- [Emoji formats](#emoji-formats)
- [Reaction resources](#reaction-resources)
- [One reaction per user and quotas](#one-reaction-per-user-and-quotas)
- [Block filtering](#block-filtering)
- [Add a reaction](#add-a-reaction)
- [Remove your reaction](#remove-your-reaction)
- [Remove all reactions of one emoji](#remove-all-reactions-of-one-emoji)
- [Clear all reactions](#clear-all-reactions)
- [List reactions on a message](#list-reactions-on-a-message)
- [List users who reacted with an emoji](#list-users-who-reacted-with-an-emoji)
- [WebSocket events](#websocket-events)
- [Rate limits](#rate-limits)
- [Errors](#errors)
- [Related endpoints](#related-endpoints)

## Authorization scopes

| Context | Rule |
| --- | --- |
| Server channels | The caller must be a server member / conversation participant and be able to **view** the channel (`messages.read`). Adding requires `messages.add_reactions`; the two moderator wipes require `messages.manage`. If the servers module is not wired, these checks fail closed (the action is denied). A server timeout blocks adds. |
| DM / group conversations | Access is by conversation participation. There is no channel permission; moderator wipes require the conversation owner or a participant with the `admin` role. |

All reaction writes and reads re-check access on every request. The `channel_id` in the URL is not trusted: for add/remove/moderate and for the reactor-list route it must match the message's real channel, otherwise the API returns the same opaque `404` as a missing message. The message-level reaction list (`GET .../reactions`) gates on message access rather than on a channel-id comparison, but still hides messages the caller cannot access.

Errors use the standard envelope described in [Errors](../errors.md). OAuth clients that need to read a user's messages request the `messages.read` scope; see [OAuth scopes](../oauth-scopes.md). Channel permission vocabulary is described in [Channels](channels.md).

## Emoji formats

| Format | Example | Notes |
| --- | --- | --- |
| Unicode | `👍`, `❤️`, `🎉`, `1️⃣` | Send the raw code points, URL-encoded in the path. ZWJ sequences (for example family or profession emoji) are accepted, with at most 3 zero-width joiners per token. |
| Custom, static | `<:pepe:123456789012345678>` | Name is 1–32 characters from `[A-Za-z0-9_]`; the ID is a bounded Snowflake. |
| Custom, animated | `<a:dance:123456789012345678>` | Same rules, with the `a` prefix. |
| Legacy shortcode | `:thumbsup:` | `:name:` with 1–32 characters from `[A-Za-z0-9_]` remains valid for existing reactions. |

Validation notes:

- Tokens are trimmed and must be no longer than 32 characters. Empty tokens, C0/DEL controls, invisible bidi controls, zero-width spaces and unpaired surrogates are rejected at the HTTP boundary with `400 Invalid emoji`. A leading `:` or `<` that is not a valid custom/shortcode form is also rejected.
- Unicode emoji are checked against allow-listed code-point ranges; plain ASCII words and arbitrary text are not emoji. Keycap sequences (`#️⃣`, `*️⃣`, `0️⃣`–`9️⃣`) are allowed.
- A custom emoji must be **available** and owned by a server the caller is a member of. Membership is resolved from the owning server's record, never from the token, so knowing an emoji ID is not enough. On server-channel messages the emoji must additionally belong to that channel's server.
- Custom emoji creation and management are separate endpoints documented in [Emojis](emojis.md).

URL-encode the emoji when placing it in a path segment:

| Emoji | Encoded path segment |
| --- | --- |
| `👍` | `%F0%9F%91%8D` |
| `❤️` | `%E2%9D%A4%EF%B8%8F` |
| `<:pepe:123456789012345678>` | `%3C%3Apepe%3A123456789012345678%3E` |
| `:thumbsup:` | `%3Athumbsup%3A` |

Server-side decoding is single-pass URL unquoting; do not double-encode.

## Reaction resources

An aggregated reaction ("pill") on a message:

```json
{
  "emoji": "👍",
  "count": 5,
  "me": true,
  "url": null,
  "is_custom": false,
  "custom_emoji_id": null
}
```

| Field | Type | Description |
| --- | --- | --- |
| `emoji` | string | Emoji identifier as stored (Unicode, shortcode or custom markup). |
| `count` | integer | Number of visible reactors with this emoji. |
| `me` | boolean | Whether the authenticated viewer has this reaction on the message. |
| `url` | string or null | Custom emoji image URL; `null` for Unicode/shortcode emoji. |
| `is_custom` | boolean | Whether the emoji is a server custom emoji. |
| `custom_emoji_id` | string or null | Snowflake ID of the custom emoji when `is_custom` is `true`. |

A reactor entry:

```json
{
  "user_id": "123456789012345678",
  "reacted_at": 1704067200000
}
```

| Field | Type | Description |
| --- | --- | --- |
| `user_id` | string | Snowflake ID of the user who reacted. |
| `reacted_at` | integer | Unix timestamp in **milliseconds** when the reaction was added. |

All IDs are Snowflake IDs serialized as decimal strings, including `channel_id` and `message_id` in request paths.

## One reaction per user and quotas

The database enforces `UNIQUE(message_id, user_id, emoji)`: a user can have at most one reaction per distinct emoji on a message.

- Adding a reaction you already have is **idempotent**: the API returns `200` and does not insert a duplicate.
- A message may hold at most **20 distinct emoji** by default (a server can override this with `max_reactions_per_message`). Adding a genuinely new emoji at the cap returns `400`. Reusing an emoji already present on the message does not consume a message slot.
- A user may hold at most **50 distinct emoji per message** by default (`max_unique_reactions_per_user`). Exceeding it returns `400`.
- Removing your reaction is idempotent when nobody else has reacted with that emoji on the message: `200` whether or not you had it. If the emoji exists on the message but was added by someone else, removal is forbidden (`403`); only your own reaction can be removed.

## Block filtering

Blocks are two-way: users you blocked **and** users who blocked you are excluded from reaction reads. Counts, the `me` flag, reactor lists and reaction totals are all computed with that filter, and the viewer-specific result is cached per credential.

You cannot react to a message whose author has blocked you or whom you have blocked (`403`). Gateway reaction events are not sent to blocked participants, and the acting user is excluded from the fan-out because the REST caller already applies its optimistic update. If the authoritative block set cannot be resolved for event fan-out, the event is dropped rather than sent to unverified recipients.

## Add a reaction

```
PUT /channels/{channel_id}/messages/{message_id}/reactions/{emoji}
```

Adds the emoji to the message for the authenticated user. Requires view access and `messages.add_reactions` on server channels, or conversation participation in a DM.

### Path parameters

| Parameter | Type | Description |
| --- | --- | --- |
| `channel_id` | string | Snowflake ID of the channel (or linked conversation id). Must match the message. |
| `message_id` | string | Snowflake ID of the message. |
| `emoji` | string | URL-encoded emoji. The server decodes and validates it. |

The `{emoji}` segment uses a greedy path converter, so everything after `/reactions/` up to the end of the path is treated as the emoji.

### Example

```bash
curl -X PUT \
  "https://api.plexichat.com/api/v1/channels/123456789012345678/messages/234567890123456789/reactions/%F0%9F%91%8D" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
{ "success": true, "message": null }
```

### Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid message/channel ID, invalid emoji, or a reaction quota was reached. |
| `401` | Missing or invalid token. |
| `403` | No view access, missing `messages.add_reactions`, timed out, a block with the message author, or a bot token was used. |
| `404` | Message not found or not in the given channel. |
| `429` | Rate limited; see `Retry-After`. |
| `500` | Internal server error. |
| `503` | Reactions module unavailable. |

A successful add emits `MESSAGE_REACTION_ADD`.

## Remove your reaction

```
DELETE /channels/{channel_id}/messages/{message_id}/reactions/{emoji}
```

Removes **your own** reaction with that emoji. Path parameters and encoding are the same as for add.

### Example

```bash
curl -X DELETE \
  "https://api.plexichat.com/api/v1/channels/123456789012345678/messages/234567890123456789/reactions/%F0%9F%91%8D" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
{ "success": true, "message": null }
```

If nobody has reacted with the emoji on the message, the call still returns `200`. If the emoji exists but belongs to another user, it returns `403`.

### Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid message/channel ID or invalid emoji. |
| `401` | Missing or invalid token. |
| `403` | No view access, block with the message author, or trying to remove someone else's reaction. |
| `404` | Message not found or not in the given channel. |
| `429` | Rate limited; see `Retry-After`. |
| `500` | Internal server error. |
| `503` | Reactions module unavailable. |

A successful removal emits `MESSAGE_REACTION_REMOVE`.

## Remove all reactions of one emoji

```
DELETE /channels/{channel_id}/messages/{message_id}/reactions/{emoji}/all
```

Moderator action: deletes every reaction with that emoji from the message. Requires `messages.manage` on server channels, or conversation owner/admin in a DM, plus view access. The action is recorded in the audit trail with the authenticated actor.

### Example

```bash
curl -X DELETE \
  "https://api.plexichat.com/api/v1/channels/123456789012345678/messages/234567890123456789/reactions/%F0%9F%91%8D/all" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
{ "success": true, "message": "Removed 12 reactions" }
```

`message` reports how many reaction rows were deleted.

### Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid message/channel ID or invalid emoji. |
| `401` | Missing or invalid token. |
| `403` | Not authorized to moderate reactions, or no view access. |
| `404` | Message not found or not in the given channel. |
| `429` | Rate limited; see `Retry-After`. |
| `500` | Internal server error. |
| `503` | Reactions module unavailable. |

A successful wipe emits `MESSAGE_REACTION_REMOVE_EMOJI`.

## Clear all reactions

```
DELETE /channels/{channel_id}/messages/{message_id}/reactions
```

Moderator action: deletes every reaction on the message. Same authorization as the single-emoji wipe (`messages.manage` on server channels, conversation owner/admin in a DM) and is audited with the authenticated actor.

### Example

```bash
curl -X DELETE \
  "https://api.plexichat.com/api/v1/channels/123456789012345678/messages/234567890123456789/reactions" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
{ "success": true, "message": null }
```

### Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid message or channel ID. |
| `401` | Missing or invalid token. |
| `403` | Not authorized to clear reactions, or no view access. |
| `404` | Message not found or not in the given channel. |
| `429` | Rate limited; see `Retry-After`. |
| `500` | Internal server error. |
| `503` | Reactions module unavailable. |

A successful clear emits `MESSAGE_REACTION_REMOVE_ALL`.

## List reactions on a message

```
GET /channels/{channel_id}/messages/{message_id}/reactions
```

Returns the aggregated, block-filtered reaction pills for a message. The caller must be able to access the message or the API returns `404`. Counts and the `me` flag are viewer-specific.

### Example

```bash
curl \
  "https://api.plexichat.com/api/v1/channels/123456789012345678/messages/234567890123456789/reactions" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
[
  {
    "emoji": "👍",
    "count": 5,
    "me": true,
    "url": null,
    "is_custom": false,
    "custom_emoji_id": null
  },
  {
    "emoji": "<:pepe:123456789012345678>",
    "count": 2,
    "me": false,
    "url": "/media/image/2025/01/15/abc123.png",
    "is_custom": true,
    "custom_emoji_id": "123456789012345678"
  }
]
```

### Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid message ID. |
| `401` | Missing or invalid token. |
| `404` | Message not found or not accessible. |
| `500` | Internal server error or reactions module unavailable. |

## List users who reacted with an emoji

```
GET /channels/{channel_id}/messages/{message_id}/reactions/{emoji}
```

Returns the users who added a specific emoji, oldest-first by user ID, excluding blocked users. The caller must be able to access the message.

### Query parameters

| Parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `limit` | integer | No | Page size, `1`–`100`; default `50`. Values outside this range are rejected by request validation. |
| `after` | string | No | Snowflake user ID cursor. Returns users whose ID is greater than this value; use the last `user_id` from the previous page. |

### Example

```bash
curl \
  "https://api.plexichat.com/api/v1/channels/123456789012345678/messages/234567890123456789/reactions/%F0%9F%91%8D?limit=25&after=123456789012345678" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
[
  { "user_id": "234567890123456789", "reacted_at": 1704067200000 },
  { "user_id": "345678901234567890", "reacted_at": 1704067300000 }
]
```

### Errors

| Status | Meaning |
| --- | --- |
| `400` | Invalid message ID, channel ID, emoji or `after` cursor. |
| `401` | Missing or invalid token. |
| `404` | Message not found, not in the given channel, or not accessible. |
| `500` | Internal server error or reactions module unavailable. |

## WebSocket events

| Event | Fired when |
| --- | --- |
| `MESSAGE_REACTION_ADD` | A user adds a reaction. |
| `MESSAGE_REACTION_REMOVE` | A user removes their own reaction. |
| `MESSAGE_REACTION_REMOVE_EMOJI` | A moderator removes all reactions of one emoji. |
| `MESSAGE_REACTION_REMOVE_ALL` | A moderator clears all reactions on a message. |

`ADD`, `REMOVE` and `REMOVE_EMOJI` carry string `user_id`, `message_id`, `channel_id` and `emoji`. `REMOVE_ALL` carries string `channel_id`, `message_id`, nullable `guild_id` and string `user_id` (the acting moderator), but **no** `emoji`.

The acting user is excluded from all four fan-outs (their REST call already applied the update), and blocked participants are excluded. Receiving reaction events requires the `GUILD_MESSAGE_REACTIONS` intent (`1 << 10`) for server channels or `DIRECT_MESSAGE_REACTIONS` (`1 << 13`) for DMs. See the [WebSocket overview](../websocket/README.md) and [Messages](messages.md).

## Rate limits

Every mutating endpoint performs a per-user rate-limit check using the authenticated user ID before touching the database. When the limit is exceeded the API returns:

```json
{ "error": { "code": 429, "message": "Rate limited. Try again in 3s" } }
```

with a `Retry-After` header giving the wait in seconds.

The canonical route patterns `PUT /channels/{id}/messages/{msg_id}/reactions/{emoji}` and `DELETE .../reactions/{emoji}` are configured as a token bucket of 1 request per 0.25 seconds with burst 1. The route keys passed by the handlers themselves (`PUT /reactions`, `DELETE /reactions`, `DELETE /reactions/emoji/all`, `DELETE /reactions/all`) have no dedicated entry and fall back to the default route policy of 60 requests per 30 seconds with burst 10. Read endpoints are not charged with these per-handler checks. Limits can be tuned by configuration; see [Rate limits](../rate-limits.md).

## Errors

Errors use the standard shape:

```json
{ "error": { "code": 404, "message": "Message not found" } }
```

Validation errors raised before the handler (for example a `limit` outside `1`–`100`) are normalized to `400` with the message `Request validation failed` by the shared error handler; they never return `422`. See [Errors](../errors.md) for the full catalogue.

## Related endpoints

- [Messages](messages.md) — send, edit, delete and read messages.
- [Channels](channels.md) — channel management and permissions.
- [Emojis](emojis.md) — create and manage custom server emojis.
- [Authentication](authentication.md) — tokens, bot credentials and scopes.
- [Rate limits](../rate-limits.md) — global and per-route policies.
- [Errors](../errors.md) — error envelope and codes.
