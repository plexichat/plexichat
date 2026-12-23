# Search API

Search messages across the conversations you can read, look up users and
public servers, and browse the server discovery directory. This document
covers the routes mounted at `/search` plus the channel-scoped message search
route.

**Base URL:** `https://api.plexichat.com/api/v1`. For local development use
`http://localhost:8000/api/v1`. Every path below is relative to that prefix,
which comes from `api.api_prefix` (default `/api/v1`). See the
[REST API reference](index.md).

## Conventions

### Authentication and scopes

Every endpoint here requires an authenticated caller. Send a user session
token as `Authorization: Bearer <token>`, or a bot token as
`Authorization: Bot <token>`; both are accepted by the common
`get_current_user` dependency. Missing, malformed or expired credentials
return `401`.

`GET /search/suggestions` and `GET /search/messages` are the exceptions: they
need a **human user token** and reject bot credentials with `403`. Message
search spans the caller's private conversations, and a bot token carries its
owner's user id, so it must not search them; bots search server channels
through the per-channel route instead.

There is no search-specific OAuth scope. Authorization comes from the
caller's identity and live visibility data (see [Access control](#access-control));
OAuth clients that read users' messages normally request the privileged
`messages.read` scope. See [Authentication](authentication.md) and
[OAuth scopes](../oauth-scopes.md).

### Identifiers

Snowflake IDs are accepted as decimal strings and serialized as decimal
strings (`SnowflakeID`). The ID query filters accept at most 32 characters;
malformed, non-positive or out-of-range values return `400`. See
[Data types](../data-types.md).

### Errors

Errors use the standard FastAPI wrapper around the route error payload:

```json
{ "detail": { "error": { "code": 400, "message": "Invalid request" } } }
```

Backend failures use the same wrapper with a domain code, for example:

```json
{ "detail": { "error": "search_backend_unavailable", "message": "Internal server error" } }
```

See [Errors](../errors.md).

### Pagination and limits

Message, user, server and suggestion queries use **opaque cursors**. Pass the
last response's `next_cursor` back as `cursor`; `next_cursor: null` means the
end of the result set. Cursor format is backend-specific (offset-based for
SQLite FTS5, keyset-based for PostgreSQL), so never construct or parse one
yourself. The `cursor` parameter accepts at most 512 characters.

| Limit | Value |
| --- | --- |
| `query` length (messages, users, servers) | at most 256 characters and 16 terms; not empty |
| `limit` (messages, users, servers) | `1`–`100`, default `25`; capped by `search.result_limit` (default `100`) |
| suggestions `q` / `limit` | at most 128 characters / `1`–`20`, default `10` |
| discovery `limit` / `offset` | `1`–`100` (default `25`) / `0`–`1000000` (default `0`) |

`GET /search/users` returns `total`, but it is only the number of results in
the current page — cursor pagination does not expose a global count. Message
and server pages have no count at all. A message search page may also stop
early (with `next_cursor: null`) when the server's 500-row scan budget is
reached, so treat search as a discovery tool rather than an exhaustive
archive scan. The discovery directory uses `offset` pagination and always
returns `next_cursor: null`.

### Rate limits

A shared, per-user search budget is enforced with `search.rate_limit_per_minute`
(default `60` requests per minute) in atomic shared storage; the global API
limits also apply. Exhausting the search budget raises a search error, which
the search routes report as `400 Invalid request`. `GET /search/suggestions`
has its own user-scoped limit of `300` requests per minute answered with
`429`, plus a short (2 second) response memo. See
[Rate limits](../rate-limits.md) and
[search configuration](../deployment/configuration/config-search.md).

## Query syntax

The `query` parameter of message search supports filters, negation and exact
phrases. Filter names are case-insensitive and are removed from the text
before it is sent to the search backend.

| Filter | Meaning | Accepted values |
| --- | --- | --- |
| `from:<user>` | Messages by an author | Username (case-insensitive), snowflake ID, or `me` / `@me` for the caller |
| `in:<channel>` | Messages in a channel | Channel name (case-insensitive, `#` stripped), or snowflake ID |
| `before:<date>` | Messages before a UTC date | `YYYY-MM-DD`, `YYYY/MM/DD`, `today`, `yesterday`, or `Nd` / `Nw` / `Nm` / `Ny` (30-day months, 365-day years) |
| `after:<date>` | Messages after a UTC date | Same formats as `before:` |
| `has:<kind>` | Messages with content of a kind | `link`, `image`, `file`, `attachment`, `embed`, `video`, `audio` |
| `mentions:<user>` | Messages mentioning a user | Same values as `from:`; matches `<@id>` and `<@!id>` |
| `pinned:<bool>` | Pinned state | `true` / `yes` / `1`, or `false` / `no` / `0` |
| `reaction:<emoji>` | Messages with a reaction | Emoji string, for example `👍` |
| `"<phrase>"` | Exact phrase | Double-quoted text; matched case-insensitively against content |

Prefix a filter with `-` to negate it, for example `-has:link` or
`-from:alice`. Relative dates are resolved to UTC and clamped to about 100
years. Control characters, overly long queries and queries with more than 16
terms are rejected with `400`.

```bash
# Messages from alice in #general since the start of 2026 that contain "deploy"
curl -G "http://localhost:8000/api/v1/search/messages" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'query=from:alice in:general after:2026-01-01 "deploy"' \
  --data-urlencode 'limit=25'
```

## Access control

Search never widens visibility:

- **Messages** are restricted to conversations the caller can read — DM/group
  participation for direct conversations, and channel visibility plus
  `messages.read` for server channels. The `conversation_id`, `server_id` and
  `channel_id` filters narrow that set; they cannot expand it. Filters such as
  `from:` and `in:` resolve globally, so every hit is re-checked against the
  caller's channel/conversation visibility before it is returned. If no
  conversation is accessible, the result page is empty.
- **Users**: `server_id` is a visibility boundary, not just a filter. The
  caller must be a member of that server or the result set is empty; the
  directory fallback used for partial matches is confined to the same member
  set. Users the caller blocked, or who blocked the caller, are always hidden.
- **Servers**: `GET /search/servers` searches public servers only.
- Result memos are keyed by the caller and by the resolved ACL scope, and
  permissions are checked live before a cached answer is served. Search
  therefore does not bypass channel, server or relationship visibility.

## Relevance and ranking

Results are ordered by a relevance score (descending). The backend provides
a base score, and the ranking engine adds these boosts:

| Result type | Boosts |
| --- | --- |
| Messages | `+2.0` per matching exact phrase; a recency factor up to `+0.3` based on age in days; `+0.2` if pinned; `+0.1` if it has attachments |
| Users | username exact `+5`, prefix `+3`, substring `+1`; display name exact `+4`, prefix `+2`, substring `+0.5`; `+0.2` per mutual server (max `2.0`); `+0.3` per mutual friend (max `3.0`) |
| Servers | name exact `+5`, prefix `+3`, substring `+1`; description substring `+0.5`; `+0.3` per matching tag; up to `+2.0` from member count (`log10`); `+1.0` if verified |

`score` is returned on user and server results. Message hits are full
[Message](messages.md#message-object) objects and do not carry a score field.

## Endpoints

### `GET /search/messages`

Search messages across accessible conversations.

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `query` | string | Yes | Search query with optional filters (see [Query syntax](#query-syntax)); at most 256 characters. |
| `conversation_id` | string | No | Snowflake ID; narrow to one conversation. |
| `server_id` | string | No | Snowflake ID; narrow to a server. |
| `channel_id` | string | No | Snowflake ID; narrow to a channel. |
| `author_id` | string | No | Snowflake ID; narrow to an author. |
| `limit` | integer | No | `1`–`100`, default `25`. |
| `cursor` | string | No | Cursor from the previous page. |

**Responses:** `200` page object; `400` invalid query or ID filter; `401`
unauthenticated; `500` internal error; `503` search backend unavailable.

```bash
curl -G "https://api.plexichat.com/api/v1/search/messages" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'query=hello from:alice' \
  --data-urlencode 'limit=25'
```

```json
{
  "results": [
    {
      "id": "123456789012345678",
      "channel_id": "234567890123456789",
      "author_id": "345678901234567890",
      "content": "Hello world",
      "created_at": 1704067200000,
      "edited_at": null,
      "attachments": [],
      "embeds": [],
      "pinned": false,
      "mentions": [],
      "reactions": [],
      "author_username": "alice",
      "author_avatar_url": "/api/v1/avatars/users/345678901234567890",
      "author_badges": []
    }
  ],
  "next_cursor": "eyJraW5kIjoibXNnIiwib2Zmc2V0IjoyNX0="
}
```

`results` contains `Message` objects (the same shape returned by the
[messages API](messages.md)); `next_cursor` is `null` on the last page. Time
values are epoch milliseconds as stored by the search index.

### `GET /search/users`

Search the user directory by username or display name (case-insensitive
partial matches). An exact email address resolves to its account through the
email blind index. Pass `server_id` to restrict results to members of a server
you belong to.

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `query` | string | Yes | Username, display name, or exact email; at most 256 characters. |
| `server_id` | string | No | Snowflake ID; limit to members of a server you are in. |
| `limit` | integer | No | `1`–`100`, default `25`. |
| `cursor` | string | No | Cursor from the previous page. |

**Responses:** `200` page object; `400` invalid query or ID; `401`
unauthenticated; `503` search backend unavailable.

```bash
curl -G "http://localhost:8000/api/v1/search/users" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'query=alice' \
  --data-urlencode 'server_id=987654321098765432' \
  --data-urlencode 'limit=25'
```

```json
{
  "items": [
    {
      "id": "345678901234567890",
      "user_id": "345678901234567890",
      "username": "alice",
      "display_name": "Alice",
      "avatar_url": "/api/v1/avatars/users/345678901234567890",
      "badges": [],
      "score": 8.5
    }
  ],
  "total": 1,
  "results": [
    {
      "id": "345678901234567890",
      "user_id": "345678901234567890",
      "username": "alice",
      "display_name": "Alice",
      "avatar_url": "/api/v1/avatars/users/345678901234567890",
      "badges": [],
      "score": 8.5
    }
  ],
  "next_cursor": null
}
```

| Field | Description |
| --- | --- |
| `items` | Canonical result list. Each entry has `id`, `user_id`, `username`, `display_name`, `avatar_url`, `badges` and `score`. |
| `total` | Number of entries in this page, **not** a global count. |
| `results` | Legacy alias that always mirrors `items`. |
| `next_cursor` | Cursor for the next page, or `null`. |

Usernames and avatar URLs are resolved in bulk from the live user directory
once per request, so `username` is not a stale index value. `badges` is
present for schema compatibility but is currently always an empty list on
this endpoint. For the exact username lookup route, see
[Users](users.md#search-for-a-user).

### `GET /search/servers`

Search **public** servers by name, description or tags.

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `query` | string | Yes | Name, description or tags; at most 256 characters. |
| `category` | string | No | Filter by category; at most 64 characters. |
| `limit` | integer | No | `1`–`100`, default `25`. |
| `cursor` | string | No | Cursor from the previous page. |

**Responses:** `200` page object; `400` invalid query; `401` unauthenticated;
`503` search backend unavailable.

```bash
curl -G "https://api.plexichat.com/api/v1/search/servers" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'query=gaming' \
  --data-urlencode 'category=gaming'
```

```json
{
  "results": [
    {
      "server_id": "123456789012345678",
      "name": "Gaming Hub",
      "description": "A place for gamers",
      "icon_url": "https://cdn.example.com/icons/123.png",
      "member_count": 1200,
      "category": "gaming",
      "score": 9.3
    }
  ],
  "next_cursor": null
}
```

### `GET /search/suggestions`

Autocomplete for search fields: filter names and the caller's own recent
queries that start with the partial input. Requires a **user token**; bot
tokens receive `403`.

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `q` | string | Yes | Partial query; at most 128 characters. |
| `limit` | integer | No | `1`–`20`, default `10`. |

**Responses:** `200` object with a `suggestions` array; `401` unauthenticated;
`403` bot token; `429` too many requests; `500` internal error.

```bash
curl -G "http://localhost:8000/api/v1/search/suggestions" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'q=has:' \
  --data-urlencode 'limit=5'
```

```json
{
  "suggestions": ["has:link", "has:image", "has:file", "has:embed", "has:video"]
}
```

### `GET /search/health`

Backend health and index diagnostics for client and Docker troubleshooting.
No query parameters.

When the search module is unavailable:

```json
{
  "enabled": false,
  "backend": null,
  "indexer": null,
  "healthy": false
}
```

When it is available:

```json
{
  "enabled": true,
  "backend": "sqlite_fts5",
  "indexer": "SQLiteFTS5Indexer",
  "healthy": true,
  "stats": { "message_count": 12000, "user_count": 500 }
}
```

| Field | Description |
| --- | --- |
| `enabled` | Whether the search module is loaded. |
| `backend` | Configured backend, such as `sqlite_fts5`, `elasticsearch` or `meilisearch`, or `null`. |
| `indexer` | Indexer class name, or `null`. |
| `healthy` | Result of the indexer health check. |
| `stats` | Index statistics reported by the backend, when available. |

Internal errors deliberately return a reduced object such as
`{"enabled": true, "healthy": false}` rather than exposing backend details.

### `GET /search/discovery/servers`

List public servers in the discovery directory, ordered by member count.
This route uses **offset** pagination, not cursors.

| Query parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `category` | string | No | Filter by category; at most 64 characters. |
| `limit` | integer | No | `1`–`100`, default `25`. |
| `offset` | integer | No | `0`–`1000000`, default `0`. |

**Responses:** `200` object with `results` and `next_cursor: null`; `401`
unauthenticated; `500` internal error.

```bash
curl -G "http://localhost:8000/api/v1/search/discovery/servers" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'category=gaming' \
  --data-urlencode 'limit=25' \
  --data-urlencode 'offset=0'
```

```json
{
  "results": [
    {
      "id": "123456789012345678",
      "server_id": "123456789012345678",
      "name": "Gaming Hub",
      "description": "A place for gamers",
      "icon_url": "https://cdn.example.com/icons/123.png",
      "banner_url": null,
      "category": "gaming",
      "tags": ["chat", "games"],
      "member_count": 1200,
      "online_count": 300,
      "verification_level": "none",
      "is_verified": false,
      "is_partnered": false,
      "listed_at": 1704067200000,
      "bumped_at": 0,
      "bump_count": 0
    }
  ],
  "next_cursor": null
}
```

### `GET /search/discovery/categories`

List the discovery categories with live listing counts. No query parameters.

**Responses:** `200` object with a `categories` array; `401` unauthenticated;
`500` internal error.

```bash
curl "http://localhost:8000/api/v1/search/discovery/categories" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

```json
{
  "categories": [
    {
      "id": "gaming",
      "name": "Gaming",
      "description": "Gaming communities",
      "icon": "🎮",
      "server_count": 42
    }
  ]
}
```

## Channel-scoped message search

### `GET /channels/{channel_id}/messages/search`

Search within one channel. This route belongs to the messages API and is
documented in full there; it returns a flat JSON array of `Message` objects
instead of a page envelope. `content` is required (at most 200 characters)
and `limit` accepts `1`–`100` (default `25`). Server channels require
`messages.read` on that channel; DMs require participation. Results are
credential-scoped and memoized for 60 seconds, with a live access check on
every request. A missing channel or denied access returns `404`.

```bash
curl -G "http://localhost:8000/api/v1/channels/123456789012345678/messages/search" \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  --data-urlencode 'content=deploy' \
  --data-urlencode 'limit=25'
```

See [Messages](messages.md#search-messages). Administrative user search and
index-reindex operations are covered in [Admin](admin.md).

## Related endpoints

* [Messages](messages.md) — message contents, channel history and channel search.
* [Channels](channels.md) — channels and `messages.read` permissions.
* [Servers](servers.md) — servers, membership and roles.
* [Users](users.md) — exact username lookup and public profiles.
* [Admin](admin.md) — administrative user search and reindexing.
* [Authentication](authentication.md) — tokens, sessions and bot credentials.
* [Rate limits](../rate-limits.md) — global and per-user request budgets.
* [Errors](../errors.md) — error envelope and status codes.
* [Data types](../data-types.md) — Snowflake ID representation.
* [Search configuration](../deployment/configuration/config-search.md) — operator settings.
