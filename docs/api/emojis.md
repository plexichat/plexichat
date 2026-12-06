# Emojis API

Manage the custom emojis that belong to a server: list the catalog, inspect a
single emoji, upload a new emoji, rename one, and delete one. This page covers
the catalog under `/servers/{server_id}/emojis`. Using an emoji in a message or
a reaction is documented in [Reactions](reactions.md).

All paths below are relative to the API prefix (`/api/v1` by default; see
[REST API](README.md)). Examples use `https://api.plexichat.com/api/v1`; for
local development use `http://localhost:8000/api/v1`.

## Before you begin

- Authenticate with a **user session token**: `Authorization: Bearer <token>`
  ([Authentication](authentication.md)). Emoji-management writes call
  `require_user_token`, so a bot token is rejected even when the bot owns the
  server.
- Reads require membership of the target server. The membership check runs on
  every request, including cache hits; if it cannot be evaluated the API fails
  closed with `503` rather than granting access.
- Writes require the server-role permission `emojis.manage` **or**
  `server.manage` ([Servers](servers.md),
  [Permissions](../end-user/permissions.md)). There is no emoji-specific OAuth
  scope: the scopes catalogued in [OAuth scopes](../oauth-scopes.md) does not
  grant emoji management, and the server-role layer rejects wildcard keys.
- Permissions come from the server roles module. If that module is not wired
  up, writes and reads are denied with `503`/`403` instead of silently
  skipping the check.

## Unicode emoji, custom emoji, and sticker packs

- **Unicode emoji** (for example `👍`) are not stored by this API. They are used
  directly as reaction tokens.
- **Custom emoji** are images uploaded to one server and identified by a
  snowflake `id`. Reference them in message content and in reactions with
  markup:
  - static: `<:name:id>` — for example `<:pepe:123456789012345678>`
  - animated: `<a:name:id>` — for example `<a:dance:123456789012345678>`
- Names are **not aliases**: the markup carries the numeric ID. Names are
  trimmed and lower-cased on write, and a legacy `:shortcode:` token is not
  resolved to a custom emoji.
- **Sticker packs are a separate catalog.** Stickers use the endpoints under
  `/stickers` (implemented in `src/api/routes/stickers.py`), and a sticker's
  `related_emoji` is a Unicode emoji string — not a custom emoji ID. Do not
  send a custom emoji ID to a sticker endpoint.

## Emoji resource

Catalog endpoints (except counts and delete) return this shape, defined as
`EmojiResponse` in `src/api/schemas/emojis.py`:

```json
{
  "id": "123456789012345678",
  "server_id": "987654321098765432",
  "name": "pepe",
  "animated": false,
  "url": "/media/emoji/2026/01/15/abc123.png",
  "available": true,
  "created_by": "111222333444555666",
  "uploader_username": "alice",
  "created_at": 1769000000000
}
```

- `id` — snowflake ID of the emoji, serialized as a string.
- `server_id` — snowflake ID of the owning server, serialized as a string.
- `name` — normalized emoji name. Secret-like strings are redacted on read.
- `animated` — `true` for GIF uploads and for WebP uploads carrying an
  animation marker; `false` otherwise.
- `url` — image URL returned by the media module (a root-relative path or an
  `http(s)` URL). It is `""` when no media module is configured; an unsafe URL
  from the media module is rejected at creation time.
- `available` — whether the emoji can be used. The list endpoint hides
  unavailable emojis; the counts endpoint includes them.
- `created_by` — snowflake ID of the uploader, serialized as a string.
- `uploader_username` — username of the uploader, or `null` when it cannot be
  resolved.
- `created_at` — creation timestamp in milliseconds.

## Endpoint summary

- `GET /servers/{server_id}/emojis` — list a server's emojis (member).
- `GET /servers/{server_id}/emojis/counts` — counts and configured caps (member).
- `GET /servers/{server_id}/emojis/{emoji_id}` — one emoji (member).
- `POST /servers/{server_id}/emojis` — upload an emoji (`emojis.manage`).
- `PATCH /servers/{server_id}/emojis/{emoji_id}` — rename an emoji (`emojis.manage`).
- `DELETE /servers/{server_id}/emojis/{emoji_id}` — delete an emoji (`emojis.manage`).

## List server emojis

Returns all available custom emojis for a server, ordered by name. You must be
a member of the server.

```
GET /api/v1/servers/{server_id}/emojis
```

```bash
curl https://api.plexichat.com/api/v1/servers/987654321098765432/emojis \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK` — a JSON array of [emoji resources](#emoji-resource). Unavailable
emojis are omitted. Reads are cached for 10 seconds (with a 2-second local
tier), but membership is checked on every request; every successful mutation
invalidates the cached list.

### Errors

- `400` — invalid server ID.
- `401` — missing or invalid token.
- `403` — not a member of this server.
- `500` — the reactions module is unavailable or the read failed.
- `503` — the servers module is unavailable, so membership cannot be checked.

## Get emoji counts

Returns current counts and configured caps for a server. You must be a member.

```
GET /api/v1/servers/{server_id}/emojis/counts
```

```bash
curl https://api.plexichat.com/api/v1/servers/987654321098765432/emojis/counts \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
{
  "static": 25,
  "animated": 10,
  "max_static": 50,
  "max_animated": 50
}
```

- `static` — number of static emojis currently stored for the server.
- `animated` — number of animated emojis currently stored for the server.
- `max_static` — configured `max_emojis_per_server` (default `50`).
- `max_animated` — configured `max_animated_emojis_per_server` (default `50`).

Counts are computed from the stored rows regardless of the `available` flag.

### Errors

- `400` — invalid server ID.
- `401` — missing or invalid token.
- `403` — not a member of this server.
- `500` — the reactions module is unavailable or the read failed.
- `503` — the servers module is unavailable.

## Get a single emoji

You must be a member of the server. The emoji must belong to the server in the
URL; an ID from another server is reported as `404`, not `403`.

```
GET /api/v1/servers/{server_id}/emojis/{emoji_id}
```

```bash
curl https://api.plexichat.com/api/v1/servers/987654321098765432/emojis/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK` with an [emoji resource](#emoji-resource).

### Errors

- `400` — invalid server ID or emoji ID.
- `401` — missing or invalid token.
- `403` — not a member of this server.
- `404` — emoji not found, or it belongs to a different server.
- `500` — the reactions module is unavailable or the read failed.
- `503` — the servers module is unavailable.

## Create an emoji

Uploads an image and creates a custom emoji for the server. Requires the
`emojis.manage` or `server.manage` server-role permission and a user token.

```
POST /api/v1/servers/{server_id}/emojis
Content-Type: multipart/form-data
```

### Request fields

- `name` (string, required) — 2–32 characters after trimming; letters (`a`–`z`),
  digits, and underscores only. Input is lower-cased before storage.
- `image` (file, required) — PNG, GIF, or WebP image. See
  [Upload rules and limits](#upload-rules-and-limits).

```bash
curl -X POST \
  https://api.plexichat.com/api/v1/servers/987654321098765432/emojis \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -F "name=pepe" \
  -F "image=@pepe.png;type=image/png"
```

### Response

`200 OK` with the created [emoji resource](#emoji-resource). The image is
uploaded through the media module; the returned `url` is whatever that module
returns. A `GUILD_EMOJIS_UPDATE` event is dispatched after a successful create.

### Errors

- `400` — invalid server ID, name, or image (format, size, dimensions,
  corrupted image, content that does not match its declared media type), or the
  server is at its emoji cap.
- `401` — missing or invalid token.
- `403` — missing `emojis.manage`/`server.manage`, or a bot token was used.
- `409` — an emoji with this name already exists in the server.
- `500` — the reactions module is unavailable or the write failed.
- `503` — the servers module is unavailable, so permission cannot be checked.

## Rename an emoji

Only the name can be changed; the image, server, and ID are immutable. Requires
`emojis.manage` or `server.manage`. Omitting `name` leaves the emoji unchanged.

```
PATCH /api/v1/servers/{server_id}/emojis/{emoji_id}
Content-Type: application/json
```

```bash
curl -X PATCH \
  https://api.plexichat.com/api/v1/servers/987654321098765432/emojis/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"happy_pepe"}'
```

The emoji is bound to the URL's server before the update: an ID belonging to a
different server returns `404`.

### Response

`200 OK` with the updated [emoji resource](#emoji-resource) and a
`GUILD_EMOJIS_UPDATE` event.

### Errors

- `400` — invalid IDs or invalid name.
- `401` — missing or invalid token.
- `403` — missing permission, or a bot token was used.
- `404` — emoji not found or bound to another server.
- `409` — an emoji with the new name already exists in the server.
- `500` — internal error.
- `503` — the reactions module is unavailable.

## Delete an emoji

Permanently removes the emoji from the server and deletes every reaction that
used it. Requires `emojis.manage` or `server.manage`.

```
DELETE /api/v1/servers/{server_id}/emojis/{emoji_id}
```

```bash
curl -X DELETE \
  https://api.plexichat.com/api/v1/servers/987654321098765432/emojis/123456789012345678 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

The emoji is bound to the URL's server before the delete; an ID from another
server returns `404`.

### Response

`200 OK`

```json
{
  "success": true,
  "message": null
}
```

A `GUILD_EMOJIS_UPDATE` event is dispatched after a successful delete.

### Errors

- `400` — invalid server ID or emoji ID.
- `401` — missing or invalid token.
- `403` — missing permission, or a bot token was used.
- `404` — emoji not found or bound to another server.
- `500` — internal error.
- `503` — the reactions module is unavailable.

## Upload rules and limits

Defaults come from `src/config_defaults.py`; deployments can override them in
configuration.

- **Name length:** 2–32 characters (`emoji_min_name_length` /
  `emoji_max_name_length`), after trimming and lower-casing. Only `[a-z0-9_]`
  is accepted. Names with UI-text metacharacters or control characters are
  rejected by the route guard.
- **File size:** the request body is capped at 5 MiB at the HTTP boundary, but
  the manager enforces `max_emoji_size` = `262144` bytes (256 KiB). The smaller
  value is the effective limit.
- **Formats:** `emoji_allowed_formats` defaults to
  `["image/png", "image/gif", "image/webp"]`. The declared media type is also
  checked against the actual file bytes, so a script-bearing file disguised as
  an image is rejected.
- **Dimensions:** at most 1024×1024 pixels.
- **Animation:** GIF uploads are always animated; WebP uploads are animated
  when the file contains an animation marker. PNG uploads are static.
- **Per-server caps:** 50 static (`max_emojis_per_server`) and 50 animated
  (`max_animated_emojis_per_server`) by default. Quotas are counted separately
  by kind and enforced atomically at insert time, so concurrent uploads cannot
  push a server over the cap.
- **Uniqueness:** names are unique per server (`UNIQUE(server_id, name)`).
  Renaming to the emoji's current name is a no-op.
- **Caching:** successful reads are cached for 10 seconds (2-second local
  tier); every create, rename, and delete invalidates the affected list,
  detail, counts, and cached reaction views.

## Using custom emojis

### In messages

Put the markup in the message `content`; the name is cosmetic and the ID is
what identifies the emoji:

```json
{
  "content": "Hello <:pepe:123456789012345678>!"
}
```

### In reactions

Use the full markup as the `{emoji}` path segment and URL-encode it. A static
emoji and an animated emoji are different tokens:

```
PUT /api/v1/channels/{channel_id}/messages/{message_id}/reactions/%3C%3Apepe%3A123456789012345678%3E
```

```bash
curl -X PUT \
  "https://api.plexichat.com/api/v1/channels/555666777888999000/messages/111222333444555666/reactions/%3C%3Apepe%3A123456789012345678%3E" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

See [Reactions](reactions.md) for reaction permissions, rate limits, and the
`is_custom` / `custom_emoji_id` fields returned with reaction aggregates.

## Rate limits

The emoji catalog endpoints have no dedicated per-route bucket. The default
global, per-user, and per-IP limits in
[Rate limits](../rate-limits.md) apply, along with any reverse-proxy limits.
Reaction add/remove calls are rate-limited separately; see
[Reactions](reactions.md). A limited request returns `429` with a `Retry-After`
header and an error body shaped like the errors below.

## WebSocket events

### GUILD_EMOJIS_UPDATE

Dispatched to the server's members when an emoji is created, renamed, or
deleted. Clients need the `GUILD_EMOJIS` intent; see
[Gateway events](../websocket/events.md) and
[Gateway overview](../websocket/index.md).

```json
{
  "op": 0,
  "t": "GUILD_EMOJIS_UPDATE",
  "d": {
    "guild_id": "987654321098765432",
    "emojis": [
      {
        "id": "123456789012345678",
        "server_id": "987654321098765432",
        "name": "pepe",
        "animated": false,
        "url": "/media/emoji/2026/01/15/abc123.png",
        "available": true,
        "created_by": "111222333444555666",
        "uploader_username": "alice",
        "created_at": 1769000000000
      }
    ]
  }
}
```

`d.emojis` is the full server catalog in the same shape as the list endpoint.
Dispatch is best-effort: it is skipped when the gateway is not set up or the
server has no members, and dispatch errors do not fail the HTTP request.

## Error format

Errors use one consistent body; the numeric `code` matches the HTTP status:

```json
{
  "error": {
    "code": 409,
    "message": "Resource already exists"
  }
}
```

## Related documentation

- [REST API](README.md) — base URL, authentication schemes, and conventions.
- [Authentication](authentication.md) — session tokens and bot tokens.
- [Servers](servers.md) — server membership and role permissions.
- [Reactions](reactions.md) — using emoji in reactions and their rate limits.
- [Rate limits](../rate-limits.md) — global and per-user limits.
- [Gateway events](../websocket/events.md) — `GUILD_EMOJIS_UPDATE` and intents.
- [OAuth scopes](../oauth-scopes.md) — why no emoji OAuth scope exists.
