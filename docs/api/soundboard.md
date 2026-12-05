# Soundboard API

Server-scoped audio clips that members can trigger in voice channels. The soundboard stores, validates and tracks clips; it does not stream audio itself — the voice layer acts on the playback acknowledgement returned by the play endpoint.

**Base URL**: `https://api.plexichat.com/api/v1` (production). Every path below is relative to this base and requires `Authorization: Bearer <token>`; see [Authentication](authentication.md).

## Access model

| Action | Endpoints | Gate |
| --- | --- | --- |
| List sounds, get a sound | `GET /servers/{server_id}/soundboard[/{sound_id}]` | Membership of the sound's server |
| Upload, edit metadata, delete, set role permissions | `POST`, `PATCH`, `DELETE`, `PUT` below | `server.soundboard.manage` **or** `server.manage` |
| Play a sound | `POST /servers/{server_id}/soundboard/{sound_id}/play` | Membership + per-sound role rules + cooldown |

`server.soundboard.manage` is a **server permission**, not an OAuth scope — see [Permissions](../end-user/permissions.md) and [OAuth scopes](../oauth-scopes.md). The HTTP route checks it with `has_permission`, and the core manager re-checks with `servers.has_permission` so a missing servers module fails closed.

Upload, metadata update, delete and role-permission endpoints also require a **user token**: bot credentials are rejected with `403 A user token is required for this endpoint`, because a bot token's `user_id` identifies its human owner. Listing, fetching and playing do not have that restriction.

## Configuration and validation

Defaults below come from the authoritative committed `soundboard` block in `src/config_defaults.py`; operators can override them in `config.yaml`.

| Key | Default | Effect |
| --- | --- | --- |
| `max_sounds_per_server` | `50` | Per-server cap, enforced atomically at INSERT time |
| `max_sound_size` | `2097152` (2 MiB) | Maximum accepted byte length |
| `max_sound_duration_seconds` | `10` | Maximum duration hint, in seconds |
| `max_sound_name_length` | `64` | Maximum stored name length |
| `allowed_formats` | `["audio/mpeg", "audio/ogg", "audio/wav", "audio/webm"]` | Containers accepted after byte-level detection |
| `default_cooldown_seconds` | `3.0` | Per-user cooldown when a sound has no explicit value |
| `max_cooldown_seconds` | `30.0` | Upper bound applied to a PATCH `cooldown` |

Validation behaviour, grounded in the routes and manager:

- **Names** are 1–64 characters at the HTTP boundary, pass the UI-text policy (no HTML metacharacters or control characters), then are trimmed and must match `^[a-zA-Z0-9_\-]+$` in the manager. Invalid names return `400`.
- **Emoji** is optional; it is passed through the same UI-text policy on upload and is bound to `UIText` (max 32 characters) on update.
- **Container format is detected from magic bytes**, never from the declared `Content-Type`: `ID3`/MP3 frame sync → `mp3`, `OggS` → `ogg`, `RIFF....WAVE` → `wav`, EBML (`1A 45 DF A3`) → `webm`. Contents are additionally verified against the detected container. A declared type that is neither `audio/*` nor `application/octet-stream`, or bytes that fail verification, return `400 Invalid request`.
- **Size** is checked twice: the declared `UploadFile.size` and the actual bytes are compared with `max_sound_size` (`413`). A separate 10 MiB read ceiling (`MAX_SOUND_UPLOAD` in `src/api/request_guards.py`) bounds how much a request can buffer; a stream that trips this cap is caught by the upload route and surfaces as `400 Could not read uploaded file`.
- **Duration** is a hint, not a clamped value: a non-finite or over-limit `duration_seconds` is rejected with `400 Invalid request`. It is not silently shortened.
- **Volume** is clamped to `0.0–1.0` on upload, on metadata update and on the per-play override. Non-finite values (`NaN`, `Infinity`) fail safe to `0.0`, not to maximum volume.
- **Cooldown**: PATCH `cooldown` must be `>= 0` and is clamped to `max_cooldown_seconds`. An explicit `0` disables the per-sound cooldown; a sound that has never been set uses `default_cooldown_seconds`. Uploads leave the value unset (`NULL`) deliberately.
- **Availability**: if the soundboard module is missing or uninitialized, or the servers module is unavailable for a permission/membership check, the route returns `503` instead of raising a raw error.
- **Format note**: detection recognises `wav` and `webm` and the default allow-list includes them, but the persisted `SoundFormat` enum defines only `MP3` and `OGG`. An upload detected as `wav`/`webm` currently fails after its media object is rolled back; the practical `format` values are `mp3` and `ogg`.

## Endpoints

### List server sounds

```
GET /api/v1/servers/{server_id}/soundboard?limit=200&offset=0
```

Returns a bounded page of the server's sounds, ordered by name. Membership is re-checked on **every** request ahead of a short (10 second) response cache, so a kick/ban/leave is visible even while a cached page is warm.

| Query parameter | Type | Default | Constraint |
| --- | --- | --- | --- |
| `limit` | integer | `200` | `1–200` |
| `offset` | integer | `0` | `0–1000000` |

- **Errors**: `400` invalid server ID, `403` not a member of this server, `503` module unavailable.
- **Response**: `200 OK` with `SoundResponse[]`.

```bash
curl -sS https://api.plexichat.com/api/v1/servers/987654321098765432/soundboard \
  -H "Authorization: Bearer <token>"
```

```json
[
  {
    "id": "123456789012345678",
    "server_id": "987654321098765432",
    "name": "airhorn",
    "format": "mp3",
    "emoji": "📢",
    "url": "/api/v1/media/soundboard/abc123.mp3",
    "size": 148210,
    "duration_seconds": 1.8,
    "volume": 1.0,
    "cooldown_seconds": 0,
    "created_by": "111222333444555666",
    "created_at": 1704067200000,
    "usage_count": 42
  }
]
```

IDs and timestamps are JSON strings/integers as shown: snowflake IDs serialise as strings, `created_at` and playback `timestamp` are epoch milliseconds.

### Upload a sound

```
POST /api/v1/servers/{server_id}/soundboard
Content-Type: multipart/form-data
```

| Form field | Type | Required | Notes |
| --- | --- | --- | --- |
| `name` | string | Yes | 1–64 characters; UI-text and manager name rules apply |
| `file` | file | Yes | Raw audio bytes; container detected from the bytes |
| `emoji` | string | No | Optional UI-text emoji label |
| `volume` | float | No | Clamped to `0.0–1.0`; defaults to `1.0` |
| `duration_seconds` | float | No | Hint only; must be finite and within the configured maximum |

The route requires a user token and the manage permission; the manager re-checks the permission and that the server still exists, then detects and verifies the container and stores the bytes through the media pipeline. The returned `url` and `size` are produced by that pipeline. A server at `max_sounds_per_server` is rejected with `400`.

```bash
curl -X POST https://api.plexichat.com/api/v1/servers/987654321098765432/soundboard \
  -H "Authorization: Bearer <token>" \
  -F "name=airhorn" \
  -F "file=@airhorn.mp3" \
  -F "emoji=📢" \
  -F "volume=1.0"
```

- **Errors**: `400` invalid name/emoji/format/duration/payload or a bot token; `403` missing manage permission; `404` server not found; `413` declared or actual size above `max_sound_size`; `500` upload/storage failure (client sees a generic message); `503` module unavailable.
- **Response**: `200 OK` with a `SoundResponse`.

### Get a sound

```
GET /api/v1/servers/{server_id}/soundboard/{sound_id}
```

Both path IDs must be canonical integers; malformed, non-positive or oversized values return `400`. A sound that does not exist, belongs to a different server, or is not visible to a member of the URL server returns `404`.

```bash
curl -sS https://api.plexichat.com/api/v1/servers/987654321098765432/soundboard/123456789012345678 \
  -H "Authorization: Bearer <token>"
```

- **Errors**: `400` invalid ID, `404` sound not found, `503` module unavailable.
- **Response**: `200 OK` with a `SoundResponse`.

### Update sound metadata

```
PATCH /api/v1/servers/{server_id}/soundboard/{sound_id}
Content-Type: application/json
```

Only metadata safe to change after upload is editable. All fields are optional.

| Field | Type | Constraint |
| --- | --- | --- |
| `name` | string | 1–64 characters; UI-text and manager name rules |
| `emoji` | string | Up to 32 characters; UI-text policy |
| `volume` | float | `0.0–1.0` (non-finite values become `0.0`) |
| `cooldown` | integer | `>= 0`, clamped to `max_cooldown_seconds`; `0` disables per-sound cooldown |

Permission is enforced in the manage operation (with the `server.manage` alternative), not by a separate HTTP gate. A sound owned by a different server than the one in the URL returns `404`.

```bash
curl -X PATCH https://api.plexichat.com/api/v1/servers/987654321098765432/soundboard/123456789012345678 \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"name":"airhorn_v2","emoji":"🔥","volume":0.8,"cooldown":5}'
```

- **Errors**: `400` invalid payload, `403` missing manage permission or bot token, `404` sound not found / wrong server, `503` module unavailable.
- **Response**: `200 OK` with a `SoundResponse`.

### Delete a sound

```
DELETE /api/v1/servers/{server_id}/soundboard/{sound_id}
```

Requires a user token and the manage permission; the sound must belong to the server in the URL. Deleting removes its role permission rows and usage-based cooldown references.

- **Errors**: `400` invalid ID, `403` missing permission or bot token, `404` sound not found, `503` module unavailable.
- **Response**: `200 OK`

```json
{ "success": true }
```

### Set role playback permission

```
PUT /api/v1/servers/{server_id}/soundboard/{sound_id}/permissions/{role_id}
Content-Type: application/json
```

Allows or denies a role. The role must belong to the **same server** as the sound; a cross-server role is rejected as `403 Access denied`. Existing allow/deny rows are updated, otherwise a new row is inserted.

```bash
curl -X PUT https://api.plexichat.com/api/v1/servers/987654321098765432/soundboard/123456789012345678/permissions/333444555666777888 \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"can_use":true}'
```

**Response** (`SoundPermissionResponse`):

```json
{
  "id": "222333444555666777",
  "sound_id": "123456789012345678",
  "role_id": "333444555666777888",
  "can_use": true
}
```

- **Errors**: `400` invalid ID or payload, `403` missing manage permission, bot token, or role from another server, `404` sound not found / wrong server, `503` module unavailable.

### Play a sound

```
POST /api/v1/servers/{server_id}/soundboard/{sound_id}/play
Content-Type: application/json
```

Records a playback attempt for the caller. No manage permission is needed, and bot tokens are accepted here.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `channel_id` | string | Yes | Voice channel the caller is connected to; must be a snowflake |
| `volume` | float | No | Per-play override, `0.0–1.0`; does not persist |

The manager requires the channel to exist, to have `channel_type == "voice"`, and to belong to the same server as the sound. The caller must be a member of the sound's server, pass the sound's role rules, and clear both the per-sound and global cooldowns. The cooldown slot is claimed atomically, so two simultaneous plays cannot both succeed.

```bash
curl -X POST https://api.plexichat.com/api/v1/servers/987654321098765432/soundboard/123456789012345678/play \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"channel_id":"444555666777888999","volume":0.9}'
```

**Response** (`SoundPlaybackResponse`):

```json
{
  "sound": {
    "id": "123456789012345678",
    "server_id": "987654321098765432",
    "name": "airhorn",
    "format": "mp3",
    "emoji": "📢",
    "url": "/api/v1/media/soundboard/abc123.mp3",
    "size": 148210,
    "duration_seconds": 1.8,
    "volume": 0.9,
    "cooldown_seconds": 3,
    "created_by": "111222333444555666",
    "created_at": 1704067200000,
    "usage_count": 43
  },
  "user_id": "111222333444555666",
  "channel_id": "444555666777888999",
  "timestamp": 1704067200000
}
```

The top-level `timestamp` and `sound.created_at` are epoch milliseconds. A volume override is reflected in the returned `sound.volume` but is not written back to the stored sound.

- **Errors**: `400` invalid payload or missing voice channel, `403` not allowed to use this sound, `404` sound/channel/server not found or a cross-server channel, `429` per-sound or global cooldown, `503` module unavailable.

## Playback permissions and cooldowns

- With **no permission rows**, every member of the server may play a sound. As soon as any rows exist they form an **allow-list with deny-wins** semantics: the caller needs at least one matching `can_use: true` row for their roles and no matching `can_use: false` row. Members whose roles match nothing are not implicitly allowed.
- Decisions are memoized for a short window, keyed by user, sound and server, and tagged with the role/membership revision. A role or membership change retires cached verdicts; local allow/deny edits clear them immediately.
- A sound with no explicitly set cooldown uses `default_cooldown_seconds` (default `3`). An explicit `0` disables the per-sound cooldown. A separate global cooldown can throttle all sounds on a server.
- Cooldown state lives in the `soundboard_user_cooldowns` table, so enforcement survives restarts and works across instances. An immediate replay returns `429 Rate limit exceeded`.

## Error format

Failures use the standard envelope described in [Error handling](../errors.md); messages are sanitized server-side.

```json
{
  "error": {
    "code": 403,
    "message": "Missing server.soundboard.manage permission"
  }
}
```

Core soundboard exceptions are translated by `src/api/routes/soundboard.py`:

| Core error / condition | HTTP status | Client message |
| --- | --- | --- |
| `SoundNotFoundError`, `ServerNotFoundError`, `ChannelNotFoundError` | `404` | `Not found` |
| Cross-server sound/channel guard | `404` | `Sound not found` |
| `NotInVoiceChannelError` | `400` | `Invalid request` |
| `PermissionDeniedError` (including a role from another server) | `403` | `Access denied` |
| `SoundCooldownError` | `429` | `Rate limit exceeded` |
| `InvalidSoundFormatError`, `InvalidSoundNameError`, `InvalidSoundUrlError`, `SoundTooLargeError`, `SoundTooLongError`, `SoundLimitError`, other `SoundboardError` | `400` | `Invalid request` |
| Security-rejected UI text | `400` | `Invalid request` (with `error.reason` / `error.field`) |
| Bot credential on a user-token endpoint | `403` | `A user token is required for this endpoint` |
| Unhandled exception | `500` | `Internal server error` |

Request validation failures are normalised to `400` (never `422`) by the shared error handler.

## Rate limits and gateway events

There is no soundboard-specific HTTP rate-limit rule in the codebase. The general global, per-user and per-IP request limits still apply — see [Rate limits](../rate-limits.md). The `429` responses described above come from per-user sound cooldowns in the manager, not from the HTTP rate limiter.

The soundboard module does not define a dedicated gateway event. A successful play returns a `SoundPlayback` acknowledgement and records a usage row; the voice layer consumes that result and handles transport. See [Voice API](voice.md) and [Gateway events](../websocket/events.md) for the event catalog.

## Source of truth

- [HTTP routes](../../src/api/routes/soundboard.py)
- [Request/response schemas](../../src/api/schemas/soundboard.py)
- [Core manager](../../src/core/soundboard/manager.py) and [playback mixin](../../src/core/soundboard/_playback.py)
- [Data models and manage permission](../../src/core/soundboard/models.py)
- [Upload read ceiling](../../src/api/request_guards.py)
- [Configuration defaults](../../src/config_defaults.py)
- [Route tests](../../src/tests/api/test_soundboard_routes.py)
