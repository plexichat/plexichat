# Notifications API

The notifications API is the authenticated, user-scoped inbox for mention
notifications: records created when a message mentions a user, a role,
`@everyone`, or `@here`. Use it for unread badges, inbox lists, and
dismissal/clearing. The four endpoints on this page live under
`/users/@me/notifications*` and are registered by `src/api/routes/notifications.py`
on the main API router (`src/api/routes/__init__.py`).

All paths below are relative to the API prefix. Use the generated OpenAPI
document for exact request and response schemas.

## Base URL and authentication

| Environment | Base URL |
|---|---|
| Production | `https://api.plexichat.com/api/v1` |
| Local development | `http://localhost:8000/api/v1` |

The prefix is `api.api_prefix` (default `/api/v1`) and operators can change it;
see [Base URL and prefixes](README.md#base-url-and-prefixes).

Every endpoint requires a **user** session token:

```
Authorization: Bearer <session-token>
```

All four handlers call `require_user_token(...)` before any service work. A bot
token is rejected with `403` even when its `user_id` is the human owner's id;
missing or invalid credentials return `401`. If the deployment enables the
optional API access-token gate, also send `X-API-Access-Token`; see
[Authentication](authentication.md).

Errors use the shared envelope `{"error":{"code":<http status>,"message":"..."}}`;
request-validation failures are normalized to `400` rather than `422`. See
[Error handling](../errors.md) and [Rate limits](../rate-limits.md).

**Scopes and rate limits.** These routes have no OAuth-style scope requirement:
access is controlled by authentication and the user-token check only. The DSAR
scope named `notifications` (`src/core/dsar/scope.py`) describes data export and
erasure coverage, not HTTP authorization. Rate limiting is enabled by default
and applied globally, per user, and per IP; this family declares no dedicated
bucket. A limited request returns `429` with `Retry-After` and `X-RateLimit-*`
headers.

## Notification object

`NotificationInfo` (`src/api/schemas/notifications.py`), as populated by
`_notif_to_response` in the route module:

| Field | Type | Description |
|---|---|---|
| `id` | string | Snowflake ID of the notification row. |
| `type` | string | Always `"mention"` from these endpoints. |
| `title` | string | Derived from the stored `mention_type`: `user` -> `You were mentioned`; `role` -> `Your role was mentioned`; `everyone`/`here` -> `@everyone mention`/`@here mention`; any other value -> `New Notification`. |
| `content` | string | Message content preview, or `""` when no preview is stored. |
| `content_preview` | string or null | Short preview of the content. The schema allows null, but this route fills it with `content_preview or ""`. |
| `read` | boolean | Whether the row has been marked read. |
| `created_at` | integer | Creation time as a Unix timestamp. |
| `link` | string or null | `/channels/{server_id}/{channel_id}/{message_id}` when both server and channel are present; otherwise `/channels/@me/{conversation_id}/{message_id}` when a conversation is present; otherwise null. |
| `sender_id` | string or null | ID of the user whose message triggered the notification (the row's `author_id`). |

The underlying `MentionType` values are `user`, `role`, `everyone`, `here`, and
`channel` (`src/core/notifications/models.py`). Rows are unique per
`(user_id, message_id)`.

## List notifications

### `GET /users/@me/notifications`

Returns the caller's notifications, newest first (`ORDER BY created_at DESC`).

**Query parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `limit` | integer | Optional | Page size, `1`-`100`, default `20`. The core manager also clamps against `max_notifications_per_page` (default `100`). |
| `unread_only` | boolean | Optional | When `true`, return only unread rows (`read = 0`). Default `false`. |

There is no page/cursor parameter and no `has_more` field on this endpoint. The
core manager supports an internal `before_id` cursor and `has_more` flag for
other consumers, but the HTTP list route does not expose them. Do not treat
`limit` as an offset.

**Response `200 OK`**

```json
{
  "notifications": [
    {
      "id": "123456789012345678",
      "type": "mention",
      "title": "You were mentioned",
      "content": "Hello @you in #general",
      "content_preview": "Hello @you in #general",
      "read": false,
      "created_at": 1704067200,
      "link": "/channels/111/222/333",
      "sender_id": "123456789012345678"
    }
  ],
  "unread_count": 3,
  "total_unread": 12
}
```

| Field | Type | Description |
|---|---|---|
| `notifications` | array of `NotificationInfo` | Up to `limit` notifications, newest first. |
| `unread_count` | integer | Sum of `mention_count` across the caller's `notif_unread` rows (the historical mention counter). Page-independent. |
| `total_unread` | integer or null | Sum of `unread_count` across the caller's `notif_unread` rows. Page-independent; use this for the unread badge. |

Both aggregates are produced by one user-scoped read of `notif_unread`
(`get_unread_totals`), never from the returned page. Marking a single
notification read or deleting it decrements these counters; `read-all` zeroes
them.

**Errors**: `400` invalid query parameter, `401` unauthenticated, `403` bot
token, `429` rate limited, `500` notification module unavailable or internal
error.

```bash
curl -s "http://localhost:8000/api/v1/users/@me/notifications?limit=20&unread_only=true" \
  -H "Authorization: Bearer $TOKEN"
```

## Mark all notifications as read

### `PUT /users/@me/notifications/read-all`

Sets `read = 1` for every unread notification owned by the caller and zeroes
the caller's `notif_unread` counters (`mention_count` and `unread_count`). It
dispatches a `NOTIFICATION_UPDATE` event with `{"all_read": true}`. Repeating
the call when nothing is unread still returns success.

**Response `200 OK`**

```json
{ "success": true, "message": null }
```

**Errors**: `401`, `403`, `429`, `500`.

```bash
curl -s -X PUT "http://localhost:8000/api/v1/users/@me/notifications/read-all" \
  -H "Authorization: Bearer $TOKEN"
```

## Mark one notification as read

### `PUT /users/@me/notifications/{notification_id}/read`

Marks a single owned notification read. The operation is idempotent:
re-marking an already-read row does nothing and does not double-decrement the
counters or emit a second event; on the real transition it dispatches
`NOTIFICATION_UPDATE` with `{"id": "<id>", "read": true}`.

**Path parameters**

| Name | Type | Description |
|---|---|---|
| `notification_id` | string | Decimal snowflake ID. Must be digits only, at most 32 characters, and parse as a positive ID within the 64-bit range; otherwise `400`. |

**Response `200 OK`**

```json
{ "success": true, "message": null }
```

| Code | Condition |
|---|---|
| 400 | Malformed notification ID |
| 401 | Missing or invalid token |
| 403 | Bot token |
| 404 | Notification not found or owned by another user |
| 429 | Rate limited |
| 500 | Internal error |

```bash
curl -s -X PUT \
  "http://localhost:8000/api/v1/users/@me/notifications/123456789012345678/read" \
  -H "Authorization: Bearer $TOKEN"
```

## Delete a notification

### `DELETE /users/@me/notifications/{notification_id}`

Permanently removes an owned notification row and dispatches
`NOTIFICATION_DELETE` with `{"id": "<id>"}`. The unread/mention counters are
decremented only when this request actually transitions an unread row;
deleting an already-read row leaves the counters unchanged. Ownership is
enforced in both the lookup and the delete, so a foreign ID returns `404`.

**Path parameters**: the same `notification_id` rules as above.

**Response `200 OK`**: `{"success": true, "message": null}`

**Errors**: `400` malformed ID, `401` unauthenticated, `403` bot token, `404`
not found or not owned by the caller, `429` rate limited, `500` internal error.

```bash
curl -s -X DELETE \
  "http://localhost:8000/api/v1/users/@me/notifications/123456789012345678" \
  -H "Authorization: Bearer $TOKEN"
```

## Delivery and live updates

- Gateway events `NOTIFICATION_CREATE`, `NOTIFICATION_UPDATE`, and
  `NOTIFICATION_DELETE` carry notification lifecycle changes; the read,
  read-all, and delete endpoints above emit the latter two. See
  [WebSocket events](../websocket/events.md).
- `content` / `content_preview` on `NOTIFICATION_CREATE` may be withheld when
  the viewer is not authorized for the message content; see
  [Message content](../websocket/events.md#message-content).
- Mobile push is prepared by the same pipeline: push payloads carry a title,
  body, and badge count, and the per-user / per-server `mobile_push` setting
  defaults to enabled (`src/core/notifications/models.py`). Device token
  registration is a separate surface (`src/api/routes/features/push.py`), not
  part of this family; use the OpenAPI document for those endpoints.
- To render badges without polling, combine `total_unread` with gateway
  `NOTIFICATION_*` events and refresh the count after `read-all`, single
  `read`, or `delete` (each of which decrements the counters).

## Client guidance

- Render the badge from `total_unread`, not from `notifications.length` or
  `unread_count`.
- Prefer targeted `PUT .../read` and `DELETE ...` calls over repeatedly
  re-fetching a large feed.
- Send notification IDs as decimal strings; malformed IDs return `400`.
- Treat `404` as "dismissed or not yours" and remove the row locally.

## Related documentation

- [REST API reference](index.md)
- [Base URL, auth, and error conventions](README.md)
- [Authentication](authentication.md)
- [Error handling](../errors.md)
- [Rate limits](../rate-limits.md)
- [Messages - Read receipts](messages.md#read-receipts)
- [WebSocket events](../websocket/events.md)
- [Data types](../data-types.md)
- [Settings](settings.md)
