# Servers API

Manage servers (also called guilds) and the resources inside them: channels, members, roles, bans, invites, webhooks, audit-log entries, and automod rules. Use this API to create, configure, and moderate servers you belong to.

Every path below is relative to the API base URL `https://api.plexichat.com/api/v1`. The default API prefix is `/api/v1`; for local development use `http://localhost:8000/api/v1`. The server router is mounted at `/servers`, so the collection routes end in `/servers/`.

All endpoints require authentication with `Authorization: Bearer <token>`. The API also accepts an authenticated session cookie when no usable bearer token is present. See [Authentication](authentication.md).

## Authorization model

Two independent layers gate these endpoints:

1. **Credential type.** Several routes are bound to a human account and reject bot tokens with `403` and the message `A user token is required for this endpoint`. A bot token carries its owner's user id, so the API refuses to let a bot exercise its owner's server authority. Routes with this restriction are marked **user token only** below.
2. **Server-scoped permissions.** Reads and writes are checked against permission keys such as `server.manage`, `roles.manage`, `members.ban`, or `server.automod`. The server owner and any role holding `administrator` receive all server permissions; other members receive the union of the grants on their assigned roles. Role permission dictionaries are validated against the `SERVER_PERMISSIONS` catalog, and wildcard keys (`*` or `namespace.*`) are rejected with `400 Invalid request`.

OAuth scopes and server permissions are different systems: the former authorize an external client's access to an account, while the latter decide what a member may do inside one server. See [Permissions](../end-user/permissions.md) and [OAuth scopes](../oauth-scopes.md).

**User token only:** list joined servers, upload an icon, list/create channels, list/update/kick members, assign/remove member roles, all role routes, all ban routes, the audit log, and all automod routes. Create/get/update/transfer/delete/leave server, "my permissions", list invites, and list webhooks do not carry that explicit guard; the core permission checks still apply.

## Conventions

* IDs are snowflakes. Request path and query ids pass a canonical range gate and invalid values return `400`. In JSON responses ids are serialized as decimal strings so JavaScript clients do not lose precision.
* Successful writes that return no resource use `{"success": true, "message": null}`.
* Errors use `{"error": {"code": <status>, "message": "<text>"}}`.
* Several read responses are memoized per credential with short TTLs, and membership or permission is re-checked on every request before a cached value is served. TTLs are noted per endpoint; mutations invalidate the affected caches.

### Endpoint index

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/servers/` | List servers you have joined |
| `POST` | `/servers/` | Create a server |
| `GET` | `/servers/{server_id}` | Get one server |
| `PATCH` | `/servers/{server_id}` | Update server settings (`server.manage`) |
| `POST` | `/servers/{server_id}/transfer` | Transfer ownership (owner only) |
| `DELETE` | `/servers/{server_id}` | Delete a server (owner only) |
| `POST` | `/servers/{server_id}/leave` | Leave a server |
| `POST` | `/servers/{server_id}/icon` | Upload a server icon |
| `GET` | `/servers/{server_id}/permissions` | Get your effective permission map |
| `GET` | `/servers/{server_id}/channels` | List visible channels |
| `POST` | `/servers/{server_id}/channels` | Create a channel |
| `GET` | `/servers/{server_id}/members` | List members (paginated) |
| `PATCH` | `/servers/{server_id}/members/{member_id}` | Update a member |
| `DELETE` | `/servers/{server_id}/members/{member_id}` | Kick a member |
| `PUT` / `DELETE` | `/servers/{server_id}/members/{member_id}/roles/{role_id}` | Assign / remove a member role |
| `GET` / `POST` | `/servers/{server_id}/roles` | List / create roles |
| `PATCH` / `DELETE` | `/servers/{server_id}/roles/{role_id}` | Update / delete a role |
| `GET` | `/servers/{server_id}/bans` | List bans |
| `PUT` / `DELETE` | `/servers/{server_id}/bans/{user_id}` | Ban / unban a user |
| `GET` | `/servers/{server_id}/invites` | List invites (`invites.manage`) |
| `GET` | `/servers/{server_id}/audit-logs` | List audit entries |
| `GET` | `/servers/{server_id}/webhooks` | List server webhooks |
| `GET` / `POST` | `/servers/{server_id}/automod/rules` | List / create automod rules |
| `PATCH` / `DELETE` | `/servers/{server_id}/automod/rules/{rule_id}` | Update / delete an automod rule |
| `GET` | `/servers/{server_id}/automod/violations` | List automod violations |
| `GET` | `/servers/{server_id}/automod/violations/{violation_id}` | Get one automod violation |

## Server resource

```json
{
  "id": "123456789012345678",
  "name": "My Server",
  "description": "A cool server",
  "icon_url": "https://cdn.example.com/icons/123.png",
  "owner_id": "123456789012345678",
  "member_count": 150,
  "default_channel_id": "234567890123456789",
  "verification_level": 0,
  "default_message_notifications": 0,
  "max_reactions_per_message": 20,
  "created_at": 1704067200000
}
```

| Field | Type | Description |
| --- | --- | --- |
| `id` | string | Snowflake id of the server. |
| `name` | string | Server name, `2`–`100` characters. |
| `description` | string or null | Server description, at most `1000` characters. |
| `icon_url` | string or null | Current icon URL. |
| `owner_id` | string | Snowflake id of the owner. |
| `member_count` | integer | Number of members. |
| `default_channel_id` | string or null | Channel selected by default when joining. |
| `verification_level` | integer | Verification level, `0`–`4`. |
| `default_message_notifications` | integer | `0` = all messages, `1` = mentions only. |
| `max_reactions_per_message` | integer | Maximum distinct reactions per message, default `20`. |
| `created_at` | integer | Creation timestamp. |

The response does not include `system_channel_id`; that field is writable only through `PATCH`.

## Server CRUD

### List joined servers

```
GET /api/v1/servers/
```

Returns the authenticated account's servers. Bot tokens are rejected. Cached for `30` seconds per credential, with a live membership check before the cache is read.

```bash
curl -s "$BASE/servers/" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array of server resources. Errors: `400` invalid request, `401` not authenticated, `500` servers module unavailable or internal error.

### Create a server

```
POST /api/v1/servers/
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | Yes | `2`–`100` characters. |
| `description` | string | No | At most `1000` characters. |
| `icon_url` | string | No | HTTP(S) icon URL. It is validated through the shared outbound-URL gate and stored on the new server. |

Creating a server makes you the owner, inserts you as the first member, creates the default `@everyone` role, creates a `general` text channel, stores that channel as the system channel, initializes default automod rules, and writes a `SERVER_CREATE` audit entry.

```bash
curl -s -X POST "$BASE/servers/" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"My New Server","description":"A place for friends"}'
```

`200 OK` with the created server resource. Errors: `400` invalid data, an invalid icon URL, or the per-user server limit; `401` not authenticated; `500` servers module unavailable or internal error.

### Get a server

```
GET /api/v1/servers/{server_id}
```

Requires membership. Cached for `60` seconds; membership is re-checked on every request, so a removed member does not keep reading a warm response.

```bash
curl -s "$BASE/servers/$SERVER_ID" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with a server resource. Errors: `400` invalid server id, `401` not authenticated, `403` access denied, `404` server does not exist or you are not a member, `500` internal error.

### Update a server

```
PATCH /api/v1/servers/{server_id}
```

Requires `server.manage`.

| Field | Type | Description |
| --- | --- | --- |
| `name` | string | `2`–`100` characters. |
| `description` | string | At most `1000` characters. |
| `icon_url` | string | HTTP(S) URL, validated by the outbound-URL gate. |
| `default_channel_id` | string or `0` | Default channel; `0` clears it. Must belong to this server. |
| `system_channel_id` | string or `0` | System-message channel; `0` clears it. |
| `verification_level` | integer | `0`–`4`. |
| `default_message_notifications` | integer | `0` or `1`. |
| `max_reactions_per_message` | integer | `1`–`200`. |

Changing `default_channel_id` invalidates the server channel caches; the server cache is invalidated on every successful update.

```bash
curl -s -X PATCH "$BASE/servers/$SERVER_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"description":"Updated description","system_channel_id":"0"}'
```

`200 OK` with the updated server resource. Errors: `400` invalid id or data (including a rejected icon URL), `401` not authenticated, `403` missing `server.manage`, `404` server not found, `500` internal error.

### Transfer ownership

```
POST /api/v1/servers/{server_id}/transfer
```

Only the current owner may call it, and the new owner must already be a member. The transfer is audit-logged and invalidates the owner and permission caches for both accounts.

```bash
curl -s -X POST "$BASE/servers/$SERVER_ID/transfer" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"new_owner_id":"234567890123456789"}'
```

`200 OK` with the server resource under its new owner. Errors: `400` invalid server or user id, `401` not authenticated, `403` only the owner may transfer, `404` server or member not found, `500` internal error.

### Delete a server

```
DELETE /api/v1/servers/{server_id}
```

Only the owner can delete a server; the delete is a soft delete and is audit-logged.

```bash
curl -s -X DELETE "$BASE/servers/$SERVER_ID" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with `{"success": true, "message": null}`. Errors: `400` invalid id, `401` not authenticated, `403` access denied or not the owner, `404` server not found, `500` internal error.

### Leave a server

```
POST /api/v1/servers/{server_id}/leave
```

Owners cannot leave their own server; transfer ownership first.

```bash
curl -s -X POST "$BASE/servers/$SERVER_ID/leave" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with a success object. Errors: `400` invalid id, `401` not authenticated, `403` `Owners cannot leave their own server`, `404` server not found, `500` internal error.

### Upload a server icon

```
POST /api/v1/servers/{server_id}/icon
Content-Type: multipart/form-data
```

**User token only.** Requires `server.manage`. The part's content type must begin with `image/`; bytes are read under a cap from `media.size_limits.icon` (default `2 * 1024 * 1024` bytes) before the avatars module validates the image. A successful upload persists the new `icon_url` and emits a `GUILD_UPDATE` event with the icon so connected clients refresh.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `file` | file | Yes | Image file; content type must be an `image/*` type. |

```bash
curl -s -X POST "$BASE/servers/$SERVER_ID/icon" \
  -H "Authorization: Bearer $TOKEN" \
  -F 'file=@icon.png;type=image/png'
```

`200 OK` with the updated server resource. Errors: `400` invalid id or invalid image file (unsupported type, invalid bytes, blocked content, or detected malware), `401` not authenticated, `403` missing `server.manage`, `404` server not found, `413` payload exceeds the configured icon limit, `500` media module unavailable or upload failed.

## Your permissions

```
GET /api/v1/servers/{server_id}/permissions
```

Returns the effective permission map for you in the server. Keys come from the server-permission catalog (`channels.view`, `channels.manage`, `messages.send`, `messages.manage`, `server.manage`, `roles.manage`, `members.kick`, `members.ban`, `server.view_audit_log`, `server.automod`, `webhooks.manage`, and others). Owners and administrators receive all keys as `true`; other members receive only keys granted by their roles.

```bash
curl -s "$BASE/servers/$SERVER_ID/permissions" -H "Authorization: Bearer $TOKEN"
```

```json
{
  "channels.view": true,
  "channels.manage": false,
  "messages.send": true,
  "messages.manage": false,
  "server.manage": false
}
```

`200 OK` with the map. Errors: `400` invalid id, `401` not authenticated, `404` server not found, `500` internal error.

## Channels

### List server channels

```
GET /api/v1/servers/{server_id}/channels
```

**User token only.** Requires membership; the result contains only channels the caller may view. Cached for `30` seconds with a live membership gate.

```bash
curl -s "$BASE/servers/$SERVER_ID/channels" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array of channel resources:

```json
[
  {
    "id": "123456789012345678",
    "server_id": "123456789012345678",
    "name": "general",
    "channel_type": "text",
    "topic": "General discussion",
    "position": 0,
    "category_id": null,
    "nsfw": false,
    "slowmode_seconds": 0,
    "read_receipts_enabled": true,
    "created_at": 1704067200000
  }
]
```

`channel_type` is one of `text`, `voice`, `announcement`, or `stage`. Errors: `400` invalid id, `401` not authenticated, `403` access denied or not a member, `404` server not found, `500` internal error.

### Create a channel

```
POST /api/v1/servers/{server_id}/channels
```

**User token only.** Requires the channel-management permission.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | Yes | `1`–`100` characters. |
| `channel_type` | string | No | `text`, `voice`, `announcement`, or `stage`; defaults to `text`. The legacy `type` alias is also read. An unrecognized value falls back to `text`. |
| `topic` | string | No | At most `1024` characters. |
| `category_id` | string | No | Id of the parent category. |
| `nsfw` | boolean | No | NSFW flag. |
| `slowmode_seconds` | integer | No | `0`–`21600`. |
| `read_receipts_enabled` | boolean | No | Whether read receipts are tracked; defaults to `true`. |

Categories are a separate core concept and are not a `channel_type` value here; use `category_id` to place a channel under an existing category. The channel caches are invalidated and a `CHANNEL_CREATE` event is dispatched to the server's members.

```bash
curl -s -X POST "$BASE/servers/$SERVER_ID/channels" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"general","channel_type":"text","topic":"General discussion"}'
```

`200 OK` with the created channel resource. Errors: `400` invalid id or data, `401` not authenticated, `403` access denied, `404` server not found, `500` internal error. See [Channels](channels.md) for editing and deleting channels.

## Members

### List server members

```
GET /api/v1/servers/{server_id}/members
```

Requires membership. Cached for `30` seconds with a live membership gate.

| Query parameter | Type | Description |
| --- | --- | --- |
| `limit` | integer | `1`–`200`, default `100`. One extra row is fetched internally to compute `has_more`. |
| `after` | string | Snowflake id of the last user seen; returns members after it. |

```bash
curl -s "$BASE/servers/$SERVER_ID/members?limit=100&after=123456789012345678" \
  -H "Authorization: Bearer $TOKEN"
```

`200 OK`:

```json
{
  "items": [
    {
      "member_id": "123456789012345679",
      "user_id": "123456789012345678",
      "username": "johndoe",
      "nickname": "John",
      "avatar_url": "https://cdn.example.com/avatars/123.png",
      "roles": ["234567890123456789"],
      "joined_at": 1704067200000,
      "presence": {"status": "online"},
      "badges": [],
      "timeout_until": null,
      "timeout_reason": null
    }
  ],
  "has_more": true
}
```

Profiles and presence are resolved in bulk; a viewer who cannot see a presence gets `offline`. Errors: `400` invalid server id or `after` cursor, `401` not authenticated, `403` not a member, `404` server not found, `500` internal error.

### Update a member

```
PATCH /api/v1/servers/{server_id}/members/{member_id}
```

**User token only.** `member_id` may be either the membership record id or the user id.

| Field | Type | Description |
| --- | --- | --- |
| `nickname` | string | At most `100` characters. |
| `muted` | boolean | Server mute state. |
| `deafened` | boolean | Server deafen state. |
| `timeout_until` | integer | Timestamp in milliseconds when the timeout ends. |
| `timeout_reason` | string | Reason recorded for the timeout. |

```bash
curl -s -X PATCH "$BASE/servers/$SERVER_ID/members/$MEMBER_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"nickname":"John"}'
```

`200 OK` with the updated member resource. Errors: `400` invalid id, `401` not authenticated, `403` permission or role-hierarchy failure, `404` member not found, `500` internal error.

### Kick a member

```
DELETE /api/v1/servers/{server_id}/members/{member_id}
```

**User token only.** `member_id` may be a membership record id or a user id. An optional JSON body carries the audit reason.

```bash
curl -s -X DELETE "$BASE/servers/$SERVER_ID/members/$MEMBER_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"Spam"}'
```

`reason` is at most `512` characters. `200 OK` with a success object; the kick invalidates the member's cached API responses immediately. Errors: `400` invalid id, `401` not authenticated, `403` permission or hierarchy failure, `404` member not found, `500` internal error.

### Assign or remove a member role

```
PUT    /api/v1/servers/{server_id}/members/{member_id}/roles/{role_id}
DELETE /api/v1/servers/{server_id}/members/{member_id}/roles/{role_id}
```

**User token only.** Role-management authorization is enforced by the core role handler; hierarchy failures return `403`. Assigning an already-held role is idempotent and returns success. Both operations invalidate the cached role listing and every viewer's cached member roster.

```bash
curl -s -X PUT "$BASE/servers/$SERVER_ID/members/$MEMBER_ID/roles/$ROLE_ID" \
  -H "Authorization: Bearer $TOKEN"
```

`200 OK` with a success object. Errors: `400` invalid id or invalid permission key, `401` not authenticated, `403` permission or hierarchy failure, `404` member or role not found, `500` internal error.

## Roles

### List roles

```
GET /api/v1/servers/{server_id}/roles
```

**User token only.** Requires `roles.manage`. Cached for `300` seconds with a live permission gate.

```bash
curl -s "$BASE/servers/$SERVER_ID/roles" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array of role resources:

```json
[
  {
    "id": "123456789012345678",
    "server_id": "123456789012345678",
    "name": "Admin",
    "color": "#ff0000",
    "position": 1,
    "permissions": {"server.manage": true},
    "hoist": true,
    "mentionable": true,
    "is_default": false
  }
]
```

Errors: `400` invalid id, `401` not authenticated, `403` missing `roles.manage`, `404` server not found, `500` internal error.

### Create a role

```
POST /api/v1/servers/{server_id}/roles
```

**User token only.** Requires `roles.manage`.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | Yes | `1`–`100` characters. |
| `color` | string | No | Hex color matching `#RRGGBB`. |
| `permissions` | object | No | Permission key → boolean. Wildcards and unknown keys return `400`. |
| `hoist` | boolean | No | Display the role separately in the member list. |
| `mentionable` | boolean | No | Whether the role may be mentioned. |

```bash
curl -s -X POST "$BASE/servers/$SERVER_ID/roles" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Moderator","color":"#00aaff","permissions":{"members.kick":true}}'
```

`200 OK` with the created role resource. A `GUILD_ROLE_CREATE` event is emitted and the role cache is invalidated. Errors: `400` invalid data, an invalid permission key, or the role limit; `401` not authenticated; `403` missing permission; `404` server not found; `500` internal error.

### Update a role

```
PATCH /api/v1/servers/{server_id}/roles/{role_id}
```

**User token only.** Requires `roles.manage`. All create fields are optional, plus `position` (integer `>= 0`) to reorder roles. `color` must match `#RRGGBB`. Emits `GUILD_ROLE_UPDATE`.

```bash
curl -s -X PATCH "$BASE/servers/$SERVER_ID/roles/$ROLE_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"position":5,"hoist":true}'
```

`200 OK` with the updated role resource. Errors: `400` invalid id, data, or permission key; `401` not authenticated; `403` permission, hierarchy, or default-role failure; `404` role not found; `500` internal error.

### Delete a role

```
DELETE /api/v1/servers/{server_id}/roles/{role_id}
```

**User token only.** Requires `roles.manage`. The default `@everyone` role cannot be deleted. Emits `GUILD_ROLE_DELETE`.

```bash
curl -s -X DELETE "$BASE/servers/$SERVER_ID/roles/$ROLE_ID" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with a success object. Errors: `400` invalid id, `401` not authenticated, `403` permission, hierarchy, or default-role failure, `404` role not found, `500` internal error.

## Bans

### List bans

```
GET /api/v1/servers/{server_id}/bans
```

**User token only.** Requires `members.ban` or the dedicated `bans.view` permission. Entries are enriched with the banned user's public profile.

```bash
curl -s "$BASE/servers/$SERVER_ID/bans" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array:

```json
[
  {
    "user_id": "123456789012345678",
    "user": {"id": "123456789012345678", "username": "spammer"},
    "reason": "Spam",
    "banned_by": "234567890123456789",
    "banned_at": 1704067200000
  }
]
```

Errors: `400` invalid id, `401` not authenticated, `403` lacking `members.ban`/`bans.view`, `404` server not found, `500` internal error.

### Ban a user

```
PUT /api/v1/servers/{server_id}/bans/{user_id}
```

**User token only.** Requires `members.ban`. You cannot ban the owner, and you cannot ban someone whose highest role is at or above yours.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `reason` | string | No | At most `512` characters. |
| `delete_message_days` | integer | No | `0`–`7`, default `0`. See the note below. |

Message purging on ban is **not implemented**: any value other than `0` is rejected with `400` and the message `Message purge on ban is not supported; retry with delete_message_days=0`. A successful ban emits `GUILD_BAN_ADD`.

```bash
curl -s -X PUT "$BASE/servers/$SERVER_ID/bans/$USER_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"reason":"Spam","delete_message_days":0}'
```

`200 OK` with a success object. Errors: `400` invalid id or unsupported purge, `401` not authenticated, `403` permission or hierarchy failure, `404` server or user not found, `409` already banned, `500` internal error.

### Unban a user

```
DELETE /api/v1/servers/{server_id}/bans/{user_id}
```

**User token only.** Requires `members.ban` and a role ranking above the target. Emits `GUILD_BAN_REMOVE`.

```bash
curl -s -X DELETE "$BASE/servers/$SERVER_ID/bans/$USER_ID" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with a success object. Errors: `400` invalid id, `401` not authenticated, `403` permission or hierarchy failure, `404` ban not found, `500` internal error.

## Invites

```
GET /api/v1/servers/{server_id}/invites
```

Requires `invites.manage`. Invites are enriched with the inviter's public profile. There is no create, delete, or vanity-URL endpoint in this router; invite lifecycle is handled by the [Channels](channels.md) endpoints.

```bash
curl -s "$BASE/servers/$SERVER_ID/invites" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array:

```json
[
  {
    "code": "abc123",
    "server_id": "123456789012345678",
    "channel_id": "234567890123456789",
    "inviter_id": "345678901234567890",
    "inviter": {"id": "345678901234567890", "username": "alice"},
    "uses": 5,
    "max_uses": 0,
    "max_age": 86400,
    "temporary": false,
    "created_at": 1704067200000,
    "expires_at": 1704153600
  }
]
```

`max_uses: 0` means unlimited uses; `max_age: 0` means the invite never expires, in which case `expires_at` is `null`. Errors: `400` invalid id, `401` not authenticated, `403` missing `invites.manage`, `404` server not found, `500` internal error.

## Audit log

```
GET /api/v1/servers/{server_id}/audit-logs
```

**User token only.** Requires `server.view_audit_log`.

| Query parameter | Type | Description |
| --- | --- | --- |
| `limit` | integer | `1`–`100`, default `50`. |

Entries are enriched with the acting user's public profile. Target names are resolved for member targets (username), role targets (role name), and channel targets (channel name); a failed resolution leaves the name absent.

```bash
curl -s "$BASE/servers/$SERVER_ID/audit-logs?limit=50" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array:

```json
[
  {
    "id": "123456789012345678",
    "server_id": "123456789012345678",
    "user_id": "234567890123456789",
    "user": {"id": "234567890123456789", "username": "alice"},
    "action": "MEMBER_KICK",
    "target_type": "member",
    "target_id": "345678901234567890",
    "target_name": "Bob",
    "changes": {},
    "reason": "Spam",
    "created_at": 1704067200000
  }
]
```

Errors: `400` invalid id, `401` not authenticated, `403` missing `server.view_audit_log`, `404` server not found, `500` internal error.

## Webhooks

```
GET /api/v1/servers/{server_id}/webhooks
```

Requires `webhooks.manage`; the list is read through the webhooks module.

```bash
curl -s "$BASE/servers/$SERVER_ID/webhooks" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array:

```json
[
  {
    "id": "123456789012345678",
    "channel_id": "234567890123456789",
    "server_id": "123456789012345678",
    "creator_id": "345678901234567890",
    "name": "My Webhook",
    "avatar_url": "https://cdn.example.com/avatars/webhook.png",
    "created_at": 1704067200000
  }
]
```

Errors: `400` invalid id, `401` not authenticated, `403` missing `webhooks.manage`, `404` server not found, `500` internal error. Channel-level webhook management is documented in [Channels](channels.md) and [Webhooks](webhooks.md).

## Automod

**User token only.** All automod routes require `server.automod`.

### List rules

```
GET /api/v1/servers/{server_id}/automod/rules
```

`200 OK` with an array of rule resources:

```json
[
  {
    "id": "123456789012345678",
    "server_id": "123456789012345678",
    "name": "Block spam",
    "rule_type": "spam",
    "enabled": true,
    "config": {},
    "actions": [{"action_type": "delete_message", "duration_seconds": null, "reason": null, "notify_user": true, "metadata": {}}],
    "applied_roles": [],
    "exempt_roles": [],
    "exempt_channels": [],
    "priority": 0,
    "check_all": false,
    "created_at": 1704067200000,
    "updated_at": 1704067200000,
    "created_by": "123456789012345678"
  }
]
```

### Create a rule

```
POST /api/v1/servers/{server_id}/automod/rules
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `name` | string | Yes | `1`–`100` characters. |
| `rule_type` | string | Yes | Must be a valid rule type; an unknown value returns `400 Invalid rule type`. |
| `config` | object | Yes | Rule configuration. |
| `actions` | array | Yes | At most `32` actions. Each has `action_type`, optional `duration_seconds`, `reason` (max `512`), `notify_user` (default `true`), and `metadata`. |
| `applied_roles` | array of strings | No | Role ids the rule applies to; empty means everyone. At most `256`. |
| `exempt_roles` | array of strings | No | Exempt role ids. At most `256`. |
| `exempt_channels` | array of strings | No | Exempt channel ids. At most `256`. |
| `priority` | integer | No | Default `0`. |
| `check_all` | boolean | No | Continue checking later rules after a match; default `false`. |
| `enabled` | boolean | No | Default `true`; passing `false` creates the rule and then disables it. |

```bash
curl -s -X POST "$BASE/servers/$SERVER_ID/automod/rules" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Block spam","rule_type":"spam","config":{},"actions":[{"action_type":"delete_message"}]}'
```

`200 OK` with the created rule resource.

### Update and delete a rule

```
PATCH    /api/v1/servers/{server_id}/automod/rules/{rule_id}
DELETE   /api/v1/servers/{server_id}/automod/rules/{rule_id}
```

Update accepts the same fields as create and applies only the ones provided; `enabled` toggles the rule. A rule that does not belong to the server returns `404`. Delete returns a success object.

### List violations

```
GET /api/v1/servers/{server_id}/automod/violations
```

| Query parameter | Type | Description |
| --- | --- | --- |
| `user_id` | string | Filter by violator user id. |
| `limit` | integer | `1`–`100`, default `50`. |
| `before` | string | Snowflake id; return violations before it. |

```bash
curl -s "$BASE/servers/$SERVER_ID/automod/violations?limit=50" -H "Authorization: Bearer $TOKEN"
```

`200 OK` with an array of violation resources. `matched_content` and `metadata` are redacted to `""` and `{}` unless the viewer holds both `channels.view` and `messages.read` on the channel where the violation occurred.

### Get a violation

```
GET /api/v1/servers/{server_id}/automod/violations/{violation_id}
```

`200 OK` with a single violation resource using the same redaction rule; `404` if the violation is not found in the server.

Automod errors: `400` invalid id or data, `401` not authenticated, `403` missing `server.automod`, `404` rule or violation not found, `500` internal error.

## Error summary

| Status | Meaning on these routes |
| --- | --- |
| `400` | Invalid snowflake or request field, invalid permission key, unsupported ban purge, or a rejected icon URL. |
| `401` | Not authenticated. |
| `403` | Access denied, missing server permission, role-hierarchy violation, bot token on a user-token-only route, or owner-only action by a non-owner. |
| `404` | Server, channel, member, role, ban, invite, rule, or violation not found; also used when the caller is not a member for the server-detail read. |
| `409` | Conflicting state, such as banning a user who is already banned. |
| `413` | Icon upload exceeds `media.size_limits.icon`. |
| `500` | A required module is unavailable or an unexpected failure occurred. |

## Related endpoints

* [Channels](channels.md) — channel editing, invite creation and deletion, channel webhooks, and attachments.
* [Messages](messages.md) — sending, editing, and pinning messages.
* [Webhooks](webhooks.md) — webhook management.
* [Reactions](reactions.md) — reactions and moderation wipes.
* [Authentication](authentication.md) — bearer tokens and session cookies.
* [Permissions](../end-user/permissions.md) — server permission keys and role grants.
* [OAuth scopes](../oauth-scopes.md) — external-client authorization scopes.
