# Features API

This document covers four related surfaces:

| Surface | Paths | Audience |
| --- | --- | --- |
| Your tier and badges | `/users/@me/features` | Any authenticated user (user token) |
| Admin feature management | `/admin/users/{user_id}/features`, `/admin/tiers`, `/admin/badges` | Admins with a concrete permission scope |
| Artifact capabilities | `/capabilities/artifacts`, `/admin/capabilities` | Users and admins respectively |
| Feature expansion | `/features/bookmarks`, `/features/forward`, `/features/scheduled-messages`, and siblings | Any authenticated user (user token) |

Every path below is relative to the configured API prefix, `/api/v1` by
default (see `api_prefix` in `src/api/app.py`). Production base URL is
`https://api.plexichat.com`; local development uses `http://localhost:8000`.
For example, the first endpoint is
`https://api.plexichat.com/api/v1/users/@me/features`.

All endpoints require `Authorization: Bearer <token>`. See
[Authentication](authentication.md). User-facing endpoints reject bot tokens
with `403` because a bot token's `user_id` is its owner's account. Admin
endpoints add their own gates (see [Admin authorization](#admin-authorization)).

Related reading: [Users](users.md), [Settings](settings.md),
[Admin API](admin.md), [Rate limits](../rate-limits.md),
[Features, flags, and capabilities](../features.md), and
[OAuth scopes](../oauth-scopes.md). Admin permission scopes are *not* OAuth
scopes; the two sets are defined in different places.

## Tiers and tier limits

A tier controls the rate-limit multiplier and the per-day/per-request limits
applied to an account. Tier definitions come from the `user_features` config
section (shipped values live in `src/config_defaults.py`) and are resolved by
`src/core/features` (`get_tier_limits`, `get_tier_configuration`). The shipped
configuration defines four tiers; `default_tier` is `standard`.

| Tier | Multiplier | Voice min/day | Video min/day | Uploads/day | File MB | Storage MB | Servers | Message length | Reactions/msg | Pins/channel | Emoji slots |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `standard` | 1.0 | 120 | 60 | 50 | 50 | 5120 | 100 | 2000 | 20 | 50 | 50 |
| `alpha` | 2.0 | 480 | 240 | 200 | 25 | 10240 | 200 | 4000 | 50 | 100 | 100 |
| `premium` | 3.0 | -1 | -1 | 500 | 100 | 51200 | 500 | 4000 | 100 | 200 | 250 |
| `staff` | 10.0 | -1 | -1 | -1 | 500 | -1 | -1 | 8000 | -1 | -1 | -1 |

`-1` means unlimited. Only the fields in `TIER_UNLIMITED_FIELDS` accept `-1`
from trusted configuration; every other limit is bounded by
`validate_tier_limits()` in `src/core/features/validation.py`, and the
`multiplier` is restricted to `0..100`.

Tier selection rules:

* A user with no `user_features` row uses `default_tier` (`standard`).
* A grant whose `expires_at` has passed also falls back to `default_tier`.
* `alpha_registration_enabled` is `true` in the shipped config, so new
  registrations are automatically granted the `alpha` tier and the
  `alpha_tester` badge by `apply_new_user_features()`.
* `DEFAULT_TIER_LIMITS` in `src/core/features/models.py` is only a built-in
  fallback for a *known* tier missing from config. It defines just
  `standard`, `alpha`, and `premium`, and its `standard` file-size default is
  10 MB, whereas the shipped config sets 50 MB. The admin tier endpoint below
  reports the resolved configuration. An unknown tier raises
  `InvalidTierError` (surfaced as `400` on the admin write endpoint).
* The multiplier is consumed by the rate limiter; see
  [Rate limits](../rate-limits.md).

## Badges

Badges are admin-controlled strings shown on profiles. The eight shipped badge
names and their display metadata (from `Badge.get_badge_info()` in
`src/core/features/models.py`) are:

| Name | Display name | Icon | Color | Description |
| --- | --- | --- | --- | --- |
| `alpha_tester` | Alpha Tester | 🧪 | `#9333ea` | Participated in Plexichat alpha testing |
| `early_supporter` | Early Supporter | 💎 | `#06b6d4` | Supported Plexichat early on |
| `staff` | Staff | ⚡ | `#ef4444` | Plexichat team member |
| `verified` | Verified | ✓ | `#22c55e` | Verified account |
| `bug_hunter` | Bug Hunter | 🐛 | `#84cc16` | Found and reported bugs |
| `contributor` | Contributor | 🔧 | `#3b82f6` | Contributed to Plexichat |
| `moderator` | Moderator | 🛡️ | `#8b5cf6` | Community moderator |
| `partner` | Partner | 🤝 | `#ec4899` | Plexichat partner |

`available_badges` is the allow-list checked by `add_badge()`; the shipped
list contains all eight names. An unrecognised badge name still renders with a
generic fallback display (title-cased name, empty description, `🏷️`,
`#6b7280`). `badge_display_limit` (default `5`) caps the core helper
`get_user_badges()`; the `/users/@me/features` endpoint documented below
returns all stored badge names, not that capped helper.

## Admin authorization

Admin routes first enforce the host-level admin perimeter implemented in
`src/api/routes/admin/utils.py`: the provisional-license host allowlist, the
proxy-spoofing guard, and the configured host allowlist. The tier/badge
feature routes call `check_host_restriction(request, require_admin_ui=False)`,
so they do not require the standalone admin UI to be enabled; the admin
capabilities route uses the default check, which returns `404` when
`admin_ui.enabled` is false.

A caller then needs either a user token whose permissions include
`administrator`, `admin.*`, or `*`, or a dedicated admin session token. On top
of that, each route requires a concrete admin scope resolved from the caller's
role grants via `check_admin_permission()`:

| Admin scope | Required by |
| --- | --- |
| `users.read` | `GET /admin/users/{user_id}/features` |
| `users.tier` | `PUT /admin/users/{user_id}/features` |
| `config.read` | `GET /admin/tiers`, `GET /admin/badges`, `GET /admin/capabilities` |

Admin membership alone is not sufficient: a narrowly scoped admin without the
listed scope receives `403`. When the database is unavailable or the
permission subsystem cannot resolve role grants, the routes fail closed with
`500` (or `403` on the scope check). These scope strings are declared in
`src/core/admin/permissions.py`; they are distinct from OAuth scopes
([OAuth scopes](../oauth-scopes.md)).

## Get your features

Requires a user token. Returns your badges with display metadata and your
current tier.

```
GET /api/v1/users/@me/features
```

```sh
curl -sS -H "Authorization: Bearer $TOKEN" \
  "${BASE:-https://api.plexichat.com/api/v1}/users/@me/features"
```

### Response

`200 OK`

```json
{
  "badges": [
    {
      "name": "alpha_tester",
      "display_name": "Alpha Tester",
      "description": "Participated in Plexichat alpha testing",
      "icon": "🧪",
      "color": "#9333ea"
    }
  ],
  "tier": "alpha",
  "tier_limits": {
    "name": "alpha",
    "multiplier": 2.0,
    "max_voice_minutes_per_day": 480,
    "max_video_minutes_per_day": 240,
    "max_file_uploads_per_day": 200,
    "max_file_size_mb": 25,
    "max_storage_mb": 10240,
    "max_servers": 200,
    "max_message_length": 4000,
    "max_reactions_per_message": 50,
    "max_pins_per_channel": 100,
    "custom_emoji_slots": 100
  }
}
```

| Field | Type | Description |
| --- | --- | --- |
| `badges` | array | Your stored badges with display information (`BadgeInfo`). |
| `tier` | string | Current tier name, e.g. `standard`, `alpha`, `premium`, `staff`. |
| `tier_limits` | object | Resolved limits for that tier (`TierLimitsResponse`). |

The sibling admin endpoint returns this value as `rate_limit_tier` instead of
`tier`; both fields hold the same tier name.

### Errors

| Status | Description |
| --- | --- |
| `401` | Not authenticated. |
| `403` | Bot token used on a user-token-only endpoint. |
| `500` | Features module not available, or fetching features failed. |

## Admin endpoints

These routes are mounted at `/api/v1/admin/...` (the admin path itself is
configurable through `admin_ui.path`). Set `ADMIN_TOKEN` to an admin credential
and `USER_ID` to the target account's snowflake in the examples below.

Error responses use the standard shape produced by `HTTPException`, for
example:

```json
{"detail": {"error": {"code": 403, "message": "Insufficient permissions"}}}
```

### Get user features

Returns feature flags, badges, and tier information for one user. Requires
admin access and the `users.read` scope.

```
GET /api/v1/admin/users/{user_id}/features
```

```sh
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "${BASE:-https://api.plexichat.com/api/v1}/admin/users/${USER_ID}/features"
```

#### Response

`200 OK`

```json
{
  "user_id": "123456789012345678",
  "rate_limit_tier": "alpha",
  "badges": ["alpha_tester", "early_supporter"],
  "tier_limits": {
    "name": "alpha",
    "multiplier": 2.0,
    "max_voice_minutes_per_day": 480,
    "max_video_minutes_per_day": 240,
    "max_file_uploads_per_day": 200,
    "max_file_size_mb": 25,
    "max_storage_mb": 10240,
    "max_servers": 200,
    "max_message_length": 4000,
    "max_reactions_per_message": 50,
    "max_pins_per_channel": 100,
    "custom_emoji_slots": 100
  },
  "expires_at": null
}
```

| Field | Type | Description |
| --- | --- | --- |
| `user_id` | string | Target user ID (echoed from the path). |
| `rate_limit_tier` | string | Current tier name. |
| `badges` | array | Badge names stored for the user. |
| `tier_limits` | object | Resolved limits for that tier. |
| `expires_at` | integer or null | Grant expiration; `null` means permanent. |

#### Errors

| Status | Description |
| --- | --- |
| `400` | Invalid user ID. |
| `401` | Not authenticated or no admin credential. |
| `403` | Admin access with `users.read` required. |
| `404` | User does not exist. |
| `500` | Database unavailable, features module unavailable, or fetch failed. |

### Update user features

Updates tier and grant expiration for one user. Requires admin access and the
`users.tier` scope. The mutation is recorded in the tamper-evident admin audit
trail as `user.tier.update`; the free-form `notes` value is deliberately not
copied into that permanent trail.

```
PUT /api/v1/admin/users/{user_id}/features
```

#### Request body

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `rate_limit_tier` | string | No | New tier name. Validated against the configured tiers and the pattern `^[A-Za-z0-9_.\-]{1,50}$`. |
| `expires_at` | integer | No | Grant expiration timestamp, bounded to `0..4102444800`; `null` means permanent. |
| `notes` | string | No | Admin notes (max 2000 characters, no control characters). |

#### Example request

```sh
curl -sS -X PUT -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"rate_limit_tier": "premium"}' \
  "${BASE:-https://api.plexichat.com/api/v1}/admin/users/${USER_ID}/features"
```

#### Response

`200 OK` with the updated `UserFeatures` resource (same shape as *Get user
features*).

#### Errors

| Status | Description |
| --- | --- |
| `400` | Invalid user ID, invalid tier, oversized/control-character notes, or out-of-range `expires_at`. |
| `401` | Not authenticated. |
| `403` | Admin access with `users.tier` required. |
| `404` | User does not exist. |
| `500` | Database unavailable, features module unavailable, or update failed. |

> Note: `expires_at` is validated here as an integer up to `4102444800`
> (`2100-01-01T00:00:00Z`). The core expiry check compares the stored value
> with the current time in **milliseconds**, so use `null` for a permanent
> grant. The separate `PUT /admin/users/{user_id}/tier` route is the other way
> to change a tier; see [Admin API](admin.md).

### Get available tiers

Returns all configured tiers and the default tier. Requires admin access and
the `config.read` scope.

```
GET /api/v1/admin/tiers
```

```sh
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "${BASE:-https://api.plexichat.com/api/v1}/admin/tiers"
```

#### Response

`200 OK`

```json
{
  "tiers": {
    "standard": {
      "name": "standard", "multiplier": 1.0,
      "max_voice_minutes_per_day": 120, "max_video_minutes_per_day": 60,
      "max_file_uploads_per_day": 50, "max_file_size_mb": 50,
      "max_storage_mb": 5120, "max_servers": 100,
      "max_message_length": 2000, "max_reactions_per_message": 20,
      "max_pins_per_channel": 50, "custom_emoji_slots": 50
    },
    "alpha": {
      "name": "alpha", "multiplier": 2.0,
      "max_voice_minutes_per_day": 480, "max_video_minutes_per_day": 240,
      "max_file_uploads_per_day": 200, "max_file_size_mb": 25,
      "max_storage_mb": 10240, "max_servers": 200,
      "max_message_length": 4000, "max_reactions_per_message": 50,
      "max_pins_per_channel": 100, "custom_emoji_slots": 100
    },
    "premium": {
      "name": "premium", "multiplier": 3.0,
      "max_voice_minutes_per_day": -1, "max_video_minutes_per_day": -1,
      "max_file_uploads_per_day": 500, "max_file_size_mb": 100,
      "max_storage_mb": 51200, "max_servers": 500,
      "max_message_length": 4000, "max_reactions_per_message": 100,
      "max_pins_per_channel": 200, "custom_emoji_slots": 250
    },
    "staff": {
      "name": "staff", "multiplier": 10.0,
      "max_voice_minutes_per_day": -1, "max_video_minutes_per_day": -1,
      "max_file_uploads_per_day": -1, "max_file_size_mb": 500,
      "max_storage_mb": -1, "max_servers": -1,
      "max_message_length": 8000, "max_reactions_per_message": -1,
      "max_pins_per_channel": -1, "custom_emoji_slots": -1
    }
  },
  "default": "standard"
}
```

Errors: `401` (no admin credential), `403` (missing `config.read`), `500`
(database/features failure or tier-config fetch failure).

### Get available badges

Returns the assignable badge catalogue with display metadata. Requires admin
access and the `config.read` scope.

```
GET /api/v1/admin/badges
```

```sh
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "${BASE:-https://api.plexichat.com/api/v1}/admin/badges"
```

#### Response

`200 OK`

```json
{
  "badges": [
    {"name": "alpha_tester", "display_name": "Alpha Tester", "description": "Participated in Plexichat alpha testing", "icon": "🧪", "color": "#9333ea"},
    {"name": "early_supporter", "display_name": "Early Supporter", "description": "Supported Plexichat early on", "icon": "💎", "color": "#06b6d4"},
    {"name": "staff", "display_name": "Staff", "description": "Plexichat team member", "icon": "⚡", "color": "#ef4444"},
    {"name": "verified", "display_name": "Verified", "description": "Verified account", "icon": "✓", "color": "#22c55e"},
    {"name": "bug_hunter", "display_name": "Bug Hunter", "description": "Found and reported bugs", "icon": "🐛", "color": "#84cc16"},
    {"name": "contributor", "display_name": "Contributor", "description": "Contributed to Plexichat", "icon": "🔧", "color": "#3b82f6"},
    {"name": "moderator", "display_name": "Moderator", "description": "Community moderator", "icon": "🛡️", "color": "#8b5cf6"},
    {"name": "partner", "display_name": "Partner", "description": "Plexichat partner", "icon": "🤝", "color": "#ec4899"}
  ]
}
```

Errors: `401`, `403` (missing `config.read`), `500`.

## Capability endpoints

Capabilities report whether each Artifacts/Suite feature is usable. The
states come from `CapabilityState` in `src/core/artifacts/capabilities.py`:
`available`, `evaluation`, `disabled_by_config`, `disabled_by_license`,
`dependency_missing`, `misconfigured`. Both catalog routes memoise the
evaluation for a short TTL; a license/config change invalidates the caches.

### Get artifact capabilities (client)

```
GET /api/v1/capabilities/artifacts
```

Requires a user token. Optional query filters:

| Parameter | Type | Description |
| --- | --- | --- |
| `feature` | string | Return only this feature key (max 128 characters). |
| `state` | string | One of the six `CapabilityState` values above. |

```sh
curl -sS -H "Authorization: Bearer $TOKEN" \
  "${BASE:-https://api.plexichat.com/api/v1}/capabilities/artifacts?state=disabled_by_license"
```

`200 OK` returns an object keyed by feature name; each value has `feature`,
`state`, `message`, and `details`. The shipped evaluator registry uses these
keys: `artifacts`, `artifacts_whiteboard`, `voice_transcription`,
`voice_recording`, `plexiscribe`, `plexiscript`, `plexiboard`, `plexistash`,
`plexisum`. `details` is scrubbed to launcher-safe values here.

```json
{
  "artifacts": {
    "feature": "artifacts",
    "state": "available",
    "message": "Artifacts are enabled.",
    "details": {"enabled": true}
  },
  "voice_transcription": {
    "feature": "voice_transcription",
    "state": "disabled_by_license",
    "message": "Voice transcription requires a license that enables the 'voice_transcription' feature.",
    "details": {"licensed_feature": "voice_transcription"}
  }
}
```

Errors: `401`, `500`. Invalid `state` enum values are rejected by FastAPI
before the handler runs.

### Get admin capabilities

```
GET /api/v1/admin/capabilities
```

Requires admin access, the host-level admin check (including
`admin_ui.enabled`), and the `config.read` scope. Unlike the client route,
`details` are returned raw (for example a transcription `provider`).

```sh
curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
  "${BASE:-https://api.plexichat.com/api/v1}/admin/capabilities"
```

`200 OK` returns `capabilities` (the raw per-feature map) plus a `summary`:

| Summary field | Type | Description |
| --- | --- | --- |
| `total` | integer | Number of catalogued features. |
| `available_count` | integer | Features in state `available`. |
| `unavailable_count` | integer | Features in any other state. |
| `available` | array | Feature names in state `available`. |
| `unavailable` | array | All other feature names. |
| `by_state` | object | Feature names grouped by each of the six states. |

```json
{
  "capabilities": {
    "artifacts": {
      "feature": "artifacts",
      "state": "available",
      "message": "Artifacts are enabled.",
      "details": {"enabled": true}
    }
  },
  "summary": {
    "total": 1,
    "available_count": 1,
    "unavailable_count": 0,
    "available": ["artifacts"],
    "unavailable": [],
    "by_state": {
      "available": ["artifacts"],
      "evaluation": [],
      "disabled_by_config": [],
      "disabled_by_license": [],
      "dependency_missing": [],
      "misconfigured": []
    }
  }
}
```

The example above is shortened; the live catalog contains the nine feature
keys listed in the client section. Errors: `401`, `403`, `500`.

## Feature expansion

Additional authenticated endpoints are mounted under `/api/v1/features`.
These require a user token (bot tokens receive `403`). The full set of
sub-routes is described in the
[feature route source README](../../src/api/routes/features/README.md).

### Bookmarks

#### Create a bookmark

```
POST /api/v1/features/bookmarks
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `message_id` | string | Yes | ID of the message to bookmark. |
| `conversation_id` | string | Yes | ID of the conversation. |
| `label` | string | No | Optional UI label, max 80 characters. |
| `url` | string | No | Optional absolute `http(s)` deep link, max 2048 characters. |

```sh
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"message_id":"123456789012345678","conversation_id":"123456789012345679","label":"important"}' \
  "${BASE:-https://api.plexichat.com/api/v1}/features/bookmarks"
```

`200 OK`:

```json
{"success": true, "bookmark": {"id": "123456789012345678"}}
```

Nonexistent messages, conversation mismatches, and non-participants all
produce the same `404 {"detail":{"error":{"code":404,"message":"Message not found"}}}`
so bookmark IDs cannot be probed.

#### List bookmarks

```
GET /api/v1/features/bookmarks
```

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `conversation_id` | string | No | Filter by conversation. |
| `limit` | integer | No | `1`–`100`, default `50`. |

`200 OK`: `{"bookmarks": [...]}`. An unviewable conversation filter returns
`404`.

#### Delete a bookmark

```
DELETE /api/v1/features/bookmarks/{message_id}
```

`200 OK`: `{"success": true}`. Deletion is idempotent by
`(user_id, message_id)`.

### Forward a message

```
POST /api/v1/features/forward
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `message_id` | string | Yes | ID of the message to forward. |
| `target_conversation_id` | string | Yes | Target conversation ID. |

```sh
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"message_id":"123456789012345678","target_conversation_id":"123456789012345679"}' \
  "${BASE:-https://api.plexichat.com/api/v1}/features/forward"
```

`200 OK`:

```json
{"success": true, "forward": {"id": "123456789012345680"}}
```

Forwarding requires `channels.view` on both conversations and, for a target
backed by a server channel, `messages.send` on that channel. Errors: `400`,
`401`, `403`.

### Scheduled messages

#### Create a scheduled message

```
POST /api/v1/features/scheduled-messages
```

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `conversation_id` | string | Yes | Target conversation ID. |
| `content` | string | Yes | Message content, 1–4000 characters, not blank. |
| `scheduled_at` | integer | Yes | Milliseconds since epoch when the message should be sent; bounded to `1..4102444800000`. |

`200 OK`:

```json
{"success": true, "scheduled_message": {"id": "123456789012345681", "scheduled_at": 1735689600000}}
```

#### List scheduled messages

```
GET /api/v1/features/scheduled-messages
```

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `conversation_id` | string | No | Filter by conversation. |
| `status` | string | No | `pending`, `scheduled`, `sent`, `cancelled`, or `failed`. |
| `limit` | integer | No | `1`–`100`, default `50`. |

`200 OK`: `{"scheduled_messages": [...]}`. An invalid `status` returns `400`.

#### Cancel a scheduled message

```
DELETE /api/v1/features/scheduled-messages/{scheduled_id}
```

`200 OK`: `{"success": true}`.

## Related endpoints

* [Users](users.md): Manage user profiles.
* [Settings](settings.md): Manage user preferences.
* [Admin API](admin.md): Admin user, role, and configuration endpoints.
* [Rate limits](../rate-limits.md): Rate limiting and tier multipliers.
* [Features, flags, and capabilities](../features.md): Core feature module.
* [OAuth scopes](../oauth-scopes.md): OAuth application scopes (distinct from
  the admin permission scopes above).
