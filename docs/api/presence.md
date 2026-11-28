# Presence API

Presence reports a user's online status and custom status. The HTTP surface is two routes implemented in `src/api/routes/presence.py`: update your own presence, and read another user's presence. A successful update also emits a `PRESENCE_UPDATE` gateway event; see [WebSocket events](../websocket/events.md).

Examples below use `https://api.plexichat.com/api/v1` (or `http://localhost:8000/api/v1` locally). Replace the base URL with your deployment's API origin. Request and response models live in `src/api/schemas/presence.py`.

## Before you start

### Authentication

Both routes resolve the caller through `get_current_user` (`src/api/middleware/authentication.py`); a missing, invalid, or expired credential returns `401`. See [Authentication](authentication.md) for token acquisition.

`PUT /users/@me/presence` is restricted to **user tokens**. `require_user_token` (`src/api/routes/users/helpers.py`) rejects a bot token with `403`, because a bot token's `user_id` is its owner and must not be allowed to overwrite the human owner's presence. `GET /users/{user_id}/presence` does not apply that guard, but its cached responses are keyed per credential so a bot token and its owner cannot share a warm entry.

### Status values

`status` is one of exactly these lowercase strings (`UserStatus` in `src/core/presence/models.py`):

| Value | Meaning |
|---|---|
| `online` | Available. |
| `idle` | Away. |
| `dnd` | Do not disturb. |
| `invisible` | Appears offline to everyone except the user themself. |
| `offline` | Offline. |

### Field validation

The HTTP model `PresenceUpdate` (`src/api/schemas/presence.py`) and the shared validators in `src/core/presence/validation.py` apply these bounds before any state is written:

| Field | Bound | Effect when violated |
|---|---|---|
| `status` | One of the five values above | `400` |
| `custom_status` | At most 128 characters; no control characters or bidirectional text overrides | `400` |
| `custom_emoji` | At most 16 characters at the HTTP boundary; no whitespace or control characters | `400` |

`custom_status` is typed as `UIText` (`src/api/schemas/policy_types.py`), which rejects control characters, bidirectional overrides, and unsafe Unicode. The shared validator applies the same rule to every caller (REST, gateway, and background jobs). Request-validation failures are rendered as `400` by the middleware in `src/api/middleware/error_handling.py`.

### Invisible is offline to everyone else

`invisible` is persisted, so the user's own `PUT` response reports `status: "invisible"`. Every other view is scrubbed: the gateway event builder `_build_presence_event_data` and the core `get_visible_presence` renderer (`src/core/presence/manager/visibility.py`) return `offline` with `custom_status: null`, `custom_emoji: null`, and `last_seen: null`. Do not try to infer invisibility from a read; it is indistinguishable from an ordinary offline user.

## Update your presence

```http
PUT /api/v1/users/@me/presence
Authorization: Bearer <user-token>
Content-Type: application/json
```

### Request body

| Field | Type | Required | Description |
|---|---|---|---|
| `status` | string | Yes | One of `online`, `idle`, `dnd`, `invisible`, `offline`. |
| `custom_status` | string or null | No | Status text, up to 128 characters. Pass `""` to clear. Omit to leave it unchanged. |
| `custom_emoji` | string or null | No | Status emoji, up to 16 characters. Omit to leave it unchanged. |

### Update semantics

The route always writes `status`. It touches the custom status **only when at least one of `custom_status` or `custom_emoji` is present in the request**:

- A status-only update preserves the existing custom status and emoji. This is the common UI case.
- An emoji-only status (`custom_status: ""` with a non-empty `custom_emoji`) is valid and is persisted.
- Only when both values resolve to empty is the custom status cleared.

On success the route invalidates warm single-user presence reads and computes the event audience from friends plus members of shared servers. Two-way blocks are removed from that audience; if the authoritative block lookup fails, the audience is withheld rather than risking a leak. The delivered `PRESENCE_UPDATE` payload contains `user_id` (string), `status`, `custom_status`, and `custom_emoji`, and every recipient is re-authorized against current relationships and server membership at the delivery boundary.

### Response `200 OK`

```json
{
  "user_id": "123456789012345678",
  "status": "online",
  "custom_status": "Working on Plexichat",
  "custom_emoji": ":computer:",
  "last_seen": 1704067200
}
```

### Errors

| Status | Condition |
|---|---|
| `400` | Invalid status, status text, emoji, or request body. |
| `401` | Missing, invalid, or expired token. |
| `403` | A bot token was used; a user token is required. |
| `404` | The user record could not be found while applying the update. |
| `500` | Presence module unavailable, or the update/fan-out failed. |

## Get a user's presence

```http
GET /api/v1/users/{user_id}/presence
Authorization: Bearer <token>
```

`user_id` is a Snowflake ID accepted as a decimal string or integer (`SnowflakeIDParam` in `src/api/schemas/common.py`).

### Visibility gate

The route re-checks authorization on **every** request before consulting any cache (`_can_view_presence` in `src/api/routes/presence.py`). You may read a presence only when you are the target, a friend of the target, or share at least one server with the target. Anyone else receives `404 User not found`. This response is intentional: `404` means "not visible to you," not necessarily "user does not exist," and it prevents enumerating arbitrary presence records.

A block does not change the status code for an otherwise-allowed viewer. The core visibility layer renders a blocked target (in either direction) as blank offline, and blocks are also excluded from event audiences.

Successful reads are memoized for 5 seconds in shared cache and 2 seconds in the local L1 cache. The relationship gate runs before the lookup, and a presence mutation invalidates cached bodies, so a revoked friendship or a status change is not served from a stale entry.

### Response `200 OK`

```json
{
  "user_id": "123456789012345678",
  "status": "online",
  "custom_status": "Working on Plexichat",
  "custom_emoji": ":computer:",
  "last_seen": 1704067200
}
```

If the user has never been online, `last_seen` is `null`. A blocked or invisible target is returned as offline with null custom fields and null `last_seen`.

### Errors

| Status | Condition |
|---|---|
| `400` | Invalid `user_id`. |
| `401` | Missing, invalid, or expired token. |
| `404` | User not found, or no relationship/shared server permits the read. |
| `500` | Presence module unavailable, or the fetch failed. |

## Presence object

Both endpoints return the same `PresenceResponse` shape:

| Field | Type | Description |
|---|---|---|
| `user_id` | string | Snowflake ID, serialized as a string. |
| `status` | string | One of the five status values. Non-self views show `offline` for invisible or blocked users. |
| `custom_status` | string or null | Custom status text, or `null` if none. |
| `custom_emoji` | string or null | Custom status emoji, or `null` if none. |
| `last_seen` | integer or null | Unix timestamp of last activity. A stored value of `0` is reported as `null`. |

The response deliberately omits transient "focused channel/server" markers, which are internal to the notification pipeline and never cross the viewer boundary.

## Examples

Set your status and a custom message:

```bash
curl -X PUT "https://api.plexichat.com/api/v1/users/@me/presence" \
  -H "Authorization: Bearer YOUR_USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "dnd",
    "custom_status": "In a meeting",
    "custom_emoji": ":calendar:"
  }'
```

Change only the status; the existing custom message is preserved:

```bash
curl -X PUT "https://api.plexichat.com/api/v1/users/@me/presence" \
  -H "Authorization: Bearer YOUR_USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"status": "online"}'
```

Clear the custom status while keeping a visible status:

```bash
curl -X PUT "https://api.plexichat.com/api/v1/users/@me/presence" \
  -H "Authorization: Bearer YOUR_USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"status": "online", "custom_status": ""}'
```

Read a friend's presence:

```bash
curl "https://api.plexichat.com/api/v1/users/123456789012345678/presence" \
  -H "Authorization: Bearer YOUR_USER_TOKEN"
```

## Related

- [WebSocket events](../websocket/events.md) — `PRESENCE_UPDATE` and typing frames.
- [Authentication](authentication.md) — obtaining and using tokens.
- [API index](index.md) — all REST resources.
- [Error responses](../errors.md) — shared error envelope and status codes.
