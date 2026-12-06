# Users API

Manage the authenticated user's profile and account, avatar, messaging preferences, DM and notes channels, public user discovery, account deletion, and GDPR Article 20 data exports.

**Base URL**: `https://api.plexichat.com/api/v1`

**Development**: `http://localhost:8000/api/v1`

The user router is assembled in `src/api/routes/__init__.py` and mounted at `/users` under the configurable API prefix (`/api/v1` by default, `src/api/config.py`). All paths below are relative to the base URL. Implementation: `src/api/routes/users/`.

## Authentication, tokens, and scopes

Every endpoint requires authentication. Send `Authorization: Bearer <token>`; browser sessions may use the cookie flow instead.

Most endpoints require a **user token**. A bot token carries its owner's user id, so `/@me` handlers that read or mutate an account reject bots with `403` and the message `A user token is required for this endpoint`. The single exception is `GET /users/@me`, which intentionally supports bots and returns a synthetic bot profile.

For external OAuth clients, the `identify` scope covers username, avatar, and banner, and `email` covers the email address. Scopes are validated server-side. See [OAuth scopes](../oauth-scopes.md) and [Authentication](authentication.md).

Errors use the standard envelope:

```json
{"error": {"code": 400, "message": "..."}}
```

Snowflakes are serialized as decimal strings. Path/query ids are parsed with the shared ASCII-only `parse_id` gate (`src/core/security/hardening`): they must be digits in `1..2^63-1`. Non-numeric, non-ASCII-digit, signed, or out-of-range values return `400`.

### Rate limits

Global, per-user, and per-IP limits apply to every route; see [Rate limits](../rate-limits.md). Route-level defaults relevant here:

| Route | Default limit |
|-------|---------------|
| `GET /users/@me` | 30 requests / 60 s, burst 10 (per user) |
| `PATCH /users/@me` | 2 requests / 60 s fixed window, 20 / hour (per user) |
| `GET /users/search` | 10 lookups / 60 s per user |
| `POST /users/@me/data-export` | 1 request / 24 h per user |

These are configurable defaults. A limited request returns `429` with rate-limit headers (`Retry-After`, `X-RateLimit-*`).

## User objects

### Private user object

`UserResponse` (`src/api/schemas/auth.py`), returned by `GET /users/@me` and `PATCH /users/@me`:

```json
{
  "id": "123456789012345678",
  "username": "johndoe",
  "email": "john@example.com",
  "avatar_url": "/api/v1/avatars/users/123456789012345678",
  "created_at": 1704067200,
  "email_verified": true,
  "totp_enabled": false,
  "age_verified": false,
  "badges": ["early_supporter"],
  "deletion_status": "active",
  "deletion_at": null
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Snowflake user ID. |
| `username` | string | Username. |
| `email` | string or null | Email address (private); `null` for bots. |
| `avatar_url` | string or null | Canonical avatar reference, or `null`. |
| `created_at` | integer | Unix timestamp of account creation. |
| `email_verified` | boolean | Whether the email is verified; `false` for bots. |
| `totp_enabled` | boolean | Whether 2FA is enabled; `false` for bots. |
| `age_verified` | boolean | Whether age is verified; `false` for bots. |
| `badges` | array of string | Badge identifiers; `[]` for bots. |
| `deletion_status` | string | Account deletion state, e.g. `active`. |
| `deletion_at` | integer or null | Scheduled deletion timestamp. |

A bot's synthetic profile has `email: null`, `avatar_url: null`, `email_verified: false`, `totp_enabled: false`, `age_verified: false`, `badges: []`, `deletion_status: "active"`, and `deletion_at: null` (`src/api/routes/users/profile.py`).

### Public user object

`UserPublicResponse` (`src/api/schemas/users.py`), returned by `GET /users/{user_id}` and `GET /users/search`. It never includes email or verification state:

```json
{
  "id": "123456789012345678",
  "username": "johndoe",
  "avatar_url": "/api/v1/avatars/users/123456789012345678",
  "created_at": 1704067200,
  "badges": []
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Snowflake user ID. |
| `username` | string | Username. |
| `avatar_url` | string or null | Avatar reference, or `null`. |
| `created_at` | integer | Unix timestamp of account creation. |
| `badges` | array of string | Profile badges; defaults to `[]`. |

## Get the current user

```
GET /api/v1/users/@me
```

Returns the private profile for the authenticated user, or a synthetic profile for a bot token. Response is cached for 60 seconds, keyed by credential so a bot token can never receive its owner's cached private profile.

```bash
curl -X GET http://localhost:8000/api/v1/users/@me \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Response** `200 OK` — a [private user object](#private-user-object).

| Status | Condition |
|--------|-----------|
| `401` | Missing or invalid token. |
| `404` | User or bot not found. |
| `500` | Auth module unavailable or internal error. |

## Update the current user

```
PATCH /api/v1/users/@me
```

Updates account credentials and profile fields. All fields are optional; omitted fields are unchanged. Requires a user token.

`UserUpdateRequest` (`src/api/schemas/users.py`):

| Field | Type | Constraints | Description |
|-------|------|-------------|-------------|
| `username` | string | 3–32 characters | New username; rejects control characters and HTML metacharacters. |
| `email` | string | ≤ 254 characters | New email; verified by the auth manager. |
| `password` | string | ≤ 1024 characters | New password; the server password policy (12–128 by default) is authoritative. |
| `current_password` | string | ≤ 1024 characters | Required for a password or email change. |
| `bio` | string | ≤ 1000 characters | Profile bio. |
| `pronouns` | string | ≤ 40 characters | Pronouns. |
| `location` | string | ≤ 100 characters | Location. |
| `timezone` | string | ≤ 64 characters | Timezone. |
| `banner_url` | string | ≤ 2048 characters | Absolute `http`/`https` banner URL. |
| `accent_color` | string | `#RRGGBB` | Profile accent colour. Any other shape returns `400`; empty string clears. |
| `social_links` | array | ≤ 10 objects | Objects with `url` (absolute HTTP(S) URL) and optional `platform` (≤ 32 characters). |
| `avatar_url` | string | ≤ 2048 characters | Must reference your uploaded avatar; see below. |

Text profile fields are cleared by sending an empty string; `social_links` is cleared by sending `[]`. `banner_url` and social-link URLs must be absolute `http`/`https` URLs without embedded credentials or control characters. `accent_color` must be exactly a six-digit hex colour (`#RRGGBB`, case-insensitive and stored lowercase).

**Credential changes**

- `password` requires `current_password`. The server calls `auth.change_password`; a wrong current password or a new password that fails policy returns `403 Incorrect current password`. The password fields are removed before the generic profile update.
- `email` also requires `current_password`, verified via `auth.verify_user_password`. A password change already verified in the same request satisfies this requirement. The auth manager resets `email_verified` to `false` so the new address must be re-verified.
- A successful, non-conflicting `username` or `email` update goes through `auth.update_user`; profile fields go through `ProfileManager.update_profile`.

**Avatar reference validation**

`avatar_url` is not a free-form URL. It must equal `/api/v1/avatars/users/{user_id}` **and** an uploaded avatar row must exist (`avatars.get_user_avatar`). Upload the image first with `POST /users/@me/avatar`; arbitrary external URLs return `400`. A missing database handle while applying the reference returns `503`.

```bash
curl -X PATCH http://localhost:8000/api/v1/users/@me \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"newusername","bio":"Hello","social_links":[{"url":"https://example.com","platform":"website"}]}'
```

```bash
curl -X PATCH http://localhost:8000/api/v1/users/@me \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"current_password":"OLD_PASSWORD","password":"NEW_PASSWORD"}'
```

**Response** `200 OK` — the updated [private user object](#private-user-object). On success the server invalidates `user_data:*{user_id}*` cache entries, emits `emit_user_update` to other sessions, and records an audit row of the changed field names (never their values).

| Status | Condition |
|--------|-----------|
| `400` | Invalid username, email, avatar reference, or profile value; or missing `current_password`. |
| `401` | Missing or invalid token. |
| `403` | Incorrect `current_password`, or a bot token. |
| `404` | User not found. |
| `409` | Username or email already in use. |
| `500` | Internal error. |
| `503` | Database unavailable while applying an avatar reference. |

## Upload an avatar

```
POST /api/v1/users/@me/avatar
```

Multipart upload of a new avatar image. Requires a user token. The upload must have an `image/*` content type and is capped at 10 MiB (`MAX_AVATAR_UPLOAD`, `src/api/request_guards.py`). The manager processes the image, stores the binary, sets `avatar_url` to `/api/v1/avatars/users/{user_id}`, invalidates avatar caches, and emits `emit_user_update`.

```bash
curl -X POST http://localhost:8000/api/v1/users/@me/avatar \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@/path/to/avatar.png"
```

**Response** `200 OK` (`UserAvatarResponse`):

```json
{
  "success": true,
  "avatar_url": "/api/v1/avatars/users/123456789012345678",
  "width": 256,
  "height": 256,
  "size": 12345,
  "animated": false
}
```

| Status | Condition |
|--------|-----------|
| `400` | File is not an image, is unreadable, too large, or invalid image data. |
| `401` | Not authenticated. |
| `500` | Upload failed or internal error. |

## Messaging settings

These are server-managed messaging preferences, distinct from the key/value preferences in [User Settings](settings.md).

### Get messaging settings

```
GET /api/v1/users/@me/messaging-settings
```

Response cached for 60 seconds per credential.

**Response** `200 OK` (`MessagingSettingsResponse`, `src/api/schemas/messages.py`):

```json
{
  "user_id": "123456789012345678",
  "read_receipts_enabled": true,
  "typing_indicators_enabled": true,
  "compact_messages_enabled": true,
  "allow_dms_from": "everyone",
  "auto_create_dms": true,
  "max_message_length": null,
  "max_attachment_size": null,
  "max_attachments_per_message": null
}
```

### Update messaging settings

```
PATCH /api/v1/users/@me/messaging-settings
```

All fields are optional and are forwarded to `messaging.update_user_message_settings`. The cached `GET` entry for the same credential is invalidated on success.

| Field | Type | Description |
|-------|------|-------------|
| `read_receipts_enabled` | boolean | Send read receipts (default `true`). |
| `typing_indicators_enabled` | boolean | Show typing indicators (default `true`). |
| `compact_messages_enabled` | boolean | Group consecutive messages from the same person (default `true`). |
| `allow_dms_from` | string | `everyone` (default), `friends`, or `none`. |
| `auto_create_dms` | boolean | Automatically create DM conversations (default `true`). |
| `max_message_length` | integer or null | Per-user override; `null` uses the global default. |
| `max_attachment_size` | integer or null | Per-user override; `null` uses the global default. |
| `max_attachments_per_message` | integer or null | Per-user override; `null` uses the global default. |

```bash
curl -X PATCH http://localhost:8000/api/v1/users/@me/messaging-settings \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"read_receipts_enabled":false,"allow_dms_from":"friends"}'
```

**Response** `200 OK` with the updated messaging-settings object. Both settings endpoints return `401` for missing/invalid tokens and `500` if the messaging module is unavailable or an internal error occurs.

## Personal notes channel

```
GET /api/v1/users/@me/notes
```

Gets or creates the personal notes channel, a single-user conversation that syncs across devices.

**Response** `200 OK` (`NotesChannelResponse`):

```json
{
  "id": "123456789012345678",
  "channel_type": "notes",
  "name": "Personal Notes",
  "last_message_id": "234567890123456789",
  "last_message_at": 1704067200
}
```

`last_message_id` and `last_message_at` are `null` when the channel has no messages. Returns `501` when notes are not implemented by the messaging backend.

## DM channels

### List DM channels

```
GET /api/v1/users/@me/channels
```

Returns the current user's DM channels, cached for 5 seconds (2-second L1 cache). Recipient names are resolved in one bulk profile lookup.

**Response** `200 OK` — array of `DMChannelResponse`:

```json
[
  {
    "id": "123456789012345678",
    "channel_type": "dm",
    "recipient_id": "234567890123456789",
    "recipient": {"id": "234567890123456789", "username": "janedoe"},
    "last_message_id": "345678901234567890"
  }
]
```

### Create a DM channel

```
POST /api/v1/users/@me/channels
```

Creates or returns an existing DM channel. The recipient's `allow_dms_from` setting is enforced by the messaging service.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `recipient_id` | string | Yes | Recipient snowflake ID. |

```bash
curl -X POST http://localhost:8000/api/v1/users/@me/channels \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"recipient_id":"234567890123456789"}'
```

**Response** `200 OK` with a `DMChannelResponse` (no `last_message_id` on a freshly created channel).

| Status | Condition |
|--------|-----------|
| `400` | Invalid recipient ID, or a self-DM. |
| `401` | Not authenticated. |
| `403` | Cannot message this user (blocked or DMs disabled). |
| `404` | Recipient not found. |
| `500` / `501` | Internal error, or DM creation not implemented. |

## Search for a user

```
GET /api/v1/users/search?username=johndoe
```

Exact-username lookup (the auth manager queries `WHERE username = ?`, so matching is case-sensitive; there is no partial or fuzzy matching). Requires a user token. The `username` parameter is required, bounded to 32 characters, and must not contain control characters. Lookups are limited to 10 per 60 seconds per user; if the limiter cannot be evaluated the request is refused with `503`.

```bash
curl -X GET "http://localhost:8000/api/v1/users/search?username=johndoe" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Response** `200 OK` — a [public user object](#public-user-object).

| Status | Condition |
|--------|-----------|
| `400` | Missing `username`, or an invalid format/length. |
| `401` | Not authenticated. |
| `403` | Bot token. |
| `404` | No user with that username. |
| `429` | Lookup quota exceeded; `Retry-After: 60` is set. |
| `500` | Internal error. |
| `503` | Rate limiter unavailable. |

See also the general [Search API](search.md).

## Get a user by ID

```
GET /api/v1/users/{user_id}
```

Returns the public profile for any user. Response is cached for 60 seconds.

| Path parameter | Type | Description |
|----------------|------|-------------|
| `user_id` | string | Snowflake ID; ASCII digits in `1..2^63-1`. |

```bash
curl -X GET http://localhost:8000/api/v1/users/123456789012345678 \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Response** `200 OK` — a [public user object](#public-user-object).

| Status | Condition |
|--------|-----------|
| `400` | Invalid user ID format. |
| `401` | Not authenticated. |
| `404` | User not found. |
| `500` | Internal error. |

## Schedule account deletion

```
DELETE /api/v1/users/@me
```

Schedules the current account for deletion. Requires a user token. The account is frozen and a grace-period countdown starts.

`UserDeletionRequest`:

```json
{
  "password": "correct horse battery staple",
  "code": "123456"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `password` | string | Yes | Current password. |
| `code` | string | No | TOTP code when 2FA is enabled. |

**Response** `200 OK`

```json
{"success": true, "message": null}
```

A successful schedule is recorded in the audit log.

| Status | Condition |
|--------|-----------|
| `400` | Invalid password or 2FA code. |
| `401` | Not authenticated. |
| `403` | Bot token. |
| `500` | Internal error. |

## Data exports (DSAR — GDPR Article 20)

Endpoints for the right to data portability, implemented in `src/api/routes/users/dsar.py` with schemas in `src/api/schemas/dsar.py`. All paths are under `/users/@me/data-export` and require a user token.

The password is verified directly against the `password_hash` column in `auth_users` using `src.utils.encryption.verify_password`, so verification does not depend on a login in the same process. A missing user row returns `404`; an unset password hash returns `400`.

Creating an export is limited to **one request per 24 hours per user** via the route's `custom_rate_limit` decorator (`RateLimitConfig(requests=1, window_seconds=86400)`). A limited request returns `429` with standard rate-limit headers.

### Request a data export

```
POST /api/v1/users/@me/data-export
```

`DSARRequestBody`:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `password` | string | Yes | Current password (≤ 1024 characters). |
| `format` | string | No | `json` (default) or `zip`. |

```bash
curl -X POST http://localhost:8000/api/v1/users/@me/data-export \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"password":"correct horse battery staple","format":"zip"}'
```

**Behavior**: verify the password (`403` on failure), enforce the 24-hour rate limit (`429`), then enqueue the export.

**Response** `200 OK`

```json
{"success": true, "message": "Data export request submitted successfully"}
```

| Status | Condition |
|--------|-----------|
| `400` | Invalid request body. |
| `401` | Not authenticated. |
| `403` | Incorrect password, or a bot token. |
| `404` | User not found. |
| `429` | Rate limit exceeded (1 per 24 hours). |
| `500` | Auth module unavailable or internal error. |

### List data export requests

```
GET /api/v1/users/@me/data-export
```

**Response** `200 OK` (`DSARRequestListResponse`):

```json
{
  "requests": [
    {
      "id": "1",
      "status": "ready",
      "requested_at": 1704067200,
      "completed_at": 1704070800,
      "expires_at": 1704675600,
      "format": "json",
      "file_size_bytes": 123456,
      "checksum": "a1b2c3"
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Snowflake request ID. |
| `status` | string | `pending`, `approved`, `generating`, `ready`, `downloaded`, `cancelled`, `expired`, or `failed`. |
| `requested_at` | integer | Unix timestamp when requested. |
| `completed_at` | integer or null | When generation finished. |
| `expires_at` | integer or null | When the download expires. |
| `format` | string | `json` or `zip`. |
| `file_size_bytes` | integer or null | Export file size in bytes. |
| `checksum` | string or null | SHA-256 checksum of the file. |

### Get a data export request

```
GET /api/v1/users/@me/data-export/{request_id}
```

`request_id` is parsed with `parse_id`; non-numeric or out-of-range values return `400 Invalid request ID`.

**Response** `200 OK` (`DSARRequestResponse`) — the same shape as one entry in the list above.

| Status | Condition |
|--------|-----------|
| `400` | Invalid request ID format. |
| `401` | Not authenticated. |
| `404` | Request not found or not owned by the current user. |
| `500` | Internal error. |

### Cancel a data export request

```
DELETE /api/v1/users/@me/data-export/{request_id}
```

Only `pending`, `approved`, or `generating` requests can be cancelled. Conditional status updates in the generation worker prevent a cancelled row from being resurrected by in-flight generation.

**Response** `200 OK`

```json
{"success": true, "message": "Data export request cancelled"}
```

| Status | Condition |
|--------|-----------|
| `400` | Invalid request ID, or a status other than `pending`/`approved`/`generating`. |
| `401` | Not authenticated. |
| `404` | Request not found. |
| `500` | Internal error. |

### Download a data export

```
GET /api/v1/users/@me/data-export/{request_id}/download
```

Streams the export file with `StreamingResponse` (no JSON `response_model`).

Preconditions:

- Status must be `ready` or `downloaded`. Re-downloading is allowed while the file is within its retention window.
- `expires_at` must be in the future; expired requests return `410`.
- The storage path must exist and be readable. The generator is constructed with the live database handle so the `database` storage backend works.

```bash
curl -OJ http://localhost:8000/api/v1/users/@me/data-export/1/download \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Response** `200 OK` — binary stream with these headers:

| Header | Description |
|--------|-------------|
| `Content-Disposition` | `attachment; filename="dsar_export_{id}.{format}"` |
| `Content-Length` | File size in bytes. |
| `Content-Type` | `application/zip` for `zip`, `application/json` for `json`. |
| `X-DSAR-Checksum` | SHA-256 checksum of the file. |
| `X-DSAR-Request-Id` | Request ID. |

The export is marked `downloaded` only after all bytes are sent. If the client disconnects mid-stream, the marker is skipped and the export remains re-downloadable; failures to mark it are logged but do not fail the download.

| Status | Condition |
|--------|-----------|
| `400` | Invalid request ID, or status is not `ready`/`downloaded`. |
| `401` | Not authenticated. |
| `404` | Request, export file, or storage path not found. |
| `410` | Download link has expired. |
| `500` | Failed to read export from storage, or internal error. |

## Related endpoints

- [User Settings](settings.md) — cloud-synced key/value preferences under `/users/@me/settings`.
- [Relationships and blocks](relationships.md) — friends, pending requests, and blocked users.
- [Presence](presence.md) — `/users/@me/presence` and `/users/{user_id}/presence`.
- [Avatars](avatars.md) — retrieve user and server avatar images.
- [Messages](messages.md) — read and send messages in DMs and channels.
- [Channels](channels.md) — channel resources and permissions.
- [Search](search.md) — cross-channel message and resource search.
- [Authentication](authentication.md) — login, registration, sessions, and 2FA.
- [OAuth scopes](../oauth-scopes.md) — catalog of application authorization scopes.
- [Rate limits](../rate-limits.md) — global, user, IP, and route-level limits.
- [API overview](index.md) — index of API reference pages.
