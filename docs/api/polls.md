# Polls API

Polls are interactive votes attached to a message. A poll has a question, two to
ten options, an optional expiry, a result-visibility setting, and one vote per
user that can be cast once and later replaced. This page documents the REST
surface defined in [`src/api/routes/polls.py`](../../src/api/routes/polls.py);
the request/response models live in
[`src/api/schemas/polls.py`](../../src/api/schemas/polls.py) and the rules in
[`src/core/polls/`](../../src/core/polls/README.md).

For prefixes, credentials, and shared response conventions, see the
[REST API overview](README.md), [Authentication](authentication.md), and the
[REST route index](index.md).

## Base URL, authentication, and conventions

All paths below are relative to the API prefix (`api.api_prefix`, default
`/api/v1`).

| Environment | Base URL |
|---|---|
| Production | `https://api.plexichat.com/api/v1` |
| Local development | `http://localhost:8000/api/v1` |

Use a runtime placeholder such as `{{BASE_URL}}` in generated clients.

- Every poll endpoint requires an authenticated caller: `Authorization: Bearer
  <session-token>` (or `Authorization: Bot <bot-token>`). See
  [Authentication](authentication.md). When `api.access_token_required` is
  enabled, product endpoints also require `X-API-Access-Token`; a missing or
  invalid value returns `401` (see the [REST API overview](README.md#authentication)).
- IDs are snowflakes. Requests accept a decimal string or an integer; responses
  always serialize them as **decimal strings** (`SnowflakeID` in
  [`src/api/schemas/common.py`](../../src/api/schemas/common.py)). Pass large IDs
  as strings so a browser client never rounds them.
- `created_at`, `ends_at`, and `ended_at` are Unix timestamps in
  **milliseconds** (see the `duration_hours` arithmetic and `bound_timestamp` in
  [`src/core/polls/limits.py`](../../src/core/polls/limits.py)). General
  timestamp conventions are in [Data types](../data-types.md).
- Errors use `{"error": {"code": <status>, "message": "<text>"}}`; request
  validation failures are normalized to `400`, not `422` (see
  [Error handling](../errors.md)).

## Endpoint summary

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/polls` | Create a poll on a message you authored. |
| `GET` | `/polls/{poll_id}` | Get poll metadata (no vote counts). |
| `GET` | `/polls/{poll_id}/results` | Get visibility-scoped vote counts. |
| `GET` | `/polls/{poll_id}/voters` | Get the voter roster (creator/moderator only). |
| `POST` | `/polls/{poll_id}/vote` | Cast your first vote. |
| `PUT` | `/polls/{poll_id}/vote` | Replace your existing vote. |
| `POST` | `/polls/{poll_id}/close` | End a poll early (creator only). |
| `DELETE` | `/polls/{poll_id}` | Delete a poll and its votes (creator only). |

## Create a poll

### `POST /polls`

Create a new poll attached to an existing message. On success the message
metadata is updated with `poll_id` (best effort: a metadata write failure is
logged and does not fail the request).

**Request body**

| Field | Type | Required | Description |
|---|---|---|---|
| `message_id` | string or integer (snowflake) | Yes | ID of an existing message that **you authored**. |
| `question` | string | Yes | `1`–`300` characters. Control characters and HTML metacharacters are rejected. |
| `options` | array of strings | Yes | `2`–`10` items. Each `1`–`100` characters; values must be distinct ignoring case and surrounding whitespace. |
| `duration_hours` | integer or null | No | `1`–`168`. Omit or pass `null` for no expiry. |
| `allow_multiple_choice` | boolean | No | Allow selecting more than one option. Default `false`. |
| `results_visibility` | string | No | `always`, `after_vote`, or `after_end`. Default `always`. |

**Behavior**

- Only the message author may attach a poll; other users receive `403`.
- A live `messages.send` grant on the message's channel is required for every
  poll write (participation alone is not enough in a server channel).
- `poll_polls.message_id` is unique: a message may carry at most one poll. A
  second create returns `409`.
- With `duration_hours` set, `ends_at` is computed from creation time. The
  periodic expiry sweep in
  [`src/api/poll_expiry.py`](../../src/api/poll_expiry.py) (and a lazy check on
  read/vote) marks the poll ended once that time passes.
- A poll can also be created inline when sending a message via the `poll` field
  on `POST /channels/{channel_id}/messages`; see [Messages](messages.md).

**Response `200 OK`** — a [PollResponse](#pollresponse).

**Errors**

| Code | Condition |
|---|---|
| `400` | Invalid/missing question, options, duration, or validation failure. |
| `401` | Not authenticated. |
| `403` | Not the message author, or missing channel `messages.send`. |
| `404` | Message not found or not accessible. |
| `409` | The message already carries a poll. |
| `500` | Polls module unavailable or internal error. |

```bash
API=http://localhost:8000/api/v1
TOKEN='<session-token>'
MESSAGE_ID='234567890123456789'

curl -sS -X POST "$API/polls" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"message_id\": \"$MESSAGE_ID\", \"question\": \"Which feature should we build next?\", \"options\": [\"Voice\", \"Video\"], \"duration_hours\": 24, \"allow_multiple_choice\": false, \"results_visibility\": \"always\"}" \
  | python3 -m json.tool
```

## Get a poll

### `GET /polls/{poll_id}`

Retrieve a poll's metadata. Vote counts are not part of this response; every
option's `vote_count` is `null`.

**Path parameters**

| Name | Type | Description |
|---|---|---|
| `poll_id` | string or integer (snowflake) | Poll ID. |

**Authorization** — a live channel-view check runs on every request before any
cache lookup. Unknown polls and polls in channels the caller cannot view both
return `404`, so poll existence is not disclosed.

**Response `200 OK`** — a [PollResponse](#pollresponse). `total_votes` is
`null` unless the caller is currently entitled to see results.

**Errors** — `400` invalid poll ID, `401` not authenticated, `404` poll not
found/inaccessible, `500` internal error.

```bash
POLL_ID='123456789012345678'
curl -sS "$API/polls/$POLL_ID" -H "Authorization: Bearer $TOKEN" \
  | python3 -m json.tool
```

## Get poll results

### `GET /polls/{poll_id}/results`

Retrieve vote totals for the authenticated viewer. What is visible depends on
`results_visibility`:

| Setting | Counts and total visible when |
|---|---|
| `always` | Always (default). |
| `after_vote` | Only after the calling user has voted. |
| `after_end` | Only once the poll has ended or its end time has passed. |

When results are hidden, each option's `vote_count` and the top-level
`total_votes` are `null` (never `0`), so a hidden tally is not mistaken for a
real zero. `user_voted` and `user_votes` always describe the caller.

`total_votes` is the number of **distinct voters**, not the number of selected
options: on a multiple-choice poll one voter contributes one to the total
regardless of how many options they selected.

**Response `200 OK`** — a [PollResultsResponse](#pollresultsresponse).

**Errors** — `400` invalid poll ID, `401` not authenticated, `404` poll not
found/inaccessible, `500` internal error.

```bash
curl -sS "$API/polls/$POLL_ID/results" -H "Authorization: Bearer $TOKEN" \
  | python3 -m json.tool
```

## Get the voter roster

### `GET /polls/{poll_id}/voters`

Return the distinct user IDs that voted, as an array of decimal strings.

This is the only poll endpoint with a per-endpoint permission requirement: the
caller must be the **poll creator** or hold the `admin.polls.view_voters`
permission. The same live channel-view gate applies. The roster also honors
result visibility: an `after_vote` poll never exposes voters, and an
`after_end` poll exposes them only once ended; in those cases the array is
empty.

**Response `200 OK`**

```json
["123456789012345678", "234567890123456789"]
```

**Errors** — `400` invalid poll ID, `401` not authenticated, `403` caller is
neither creator nor moderator, `404` poll not found/inaccessible, `500`
internal error.

```bash
curl -sS "$API/polls/$POLL_ID/voters" -H "Authorization: Bearer $TOKEN" \
  | python3 -m json.tool
```

## Vote on a poll

### `POST /polls/{poll_id}/vote`

Cast your first vote.

**Request body**

| Field | Type | Required | Description |
|---|---|---|---|
| `option_ids` | array of strings or integers (snowflakes) | Yes | `1`–`10` IDs, each belonging to this poll, with no duplicates. More than one is allowed only when `allow_multiple_choice` is `true`. |

**Semantics**

- Exactly **one vote per user per poll** is enforced by a database unique
  constraint on `(poll_id, user_id)` in `poll_voters`. A second `POST` from the
  same user returns `400`; use `PUT` to change the selection instead.
- The poll must still be open. A creator close or the expiry sweep that lands
  between validation and the write aborts the vote (`400`).
- A live `messages.send` grant on the poll's channel is required.

**Response `200 OK`** — a [PollResultsResponse](#pollresultsresponse) with the
updated totals and the caller's own votes.

**Errors** — `400` invalid/unknown option, poll ended, already voted, or
multiple selections on a single-choice poll; `401` not authenticated; `403`
missing channel `messages.send`; `404` poll not found; `500` internal error.

```bash
OPTION_ID='111'
curl -sS -X POST "$API/polls/$POLL_ID/vote" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"option_ids\": [\"$OPTION_ID\"]}" | python3 -m json.tool
```

## Change your vote

### `PUT /polls/{poll_id}/vote`

Replace your current selection. The request body is the same as for `POST`.

Internally the caller's per-option rows are deleted and the new selections are
inserted in one transaction; the voter registration is preserved, so the
distinct-voter total does not change. Unlike `POST`, this operation does not
reject an existing vote — it is the endpoint for revising one. It still
requires an open poll and a live `messages.send` grant.

**Response `200 OK`** — a [PollResultsResponse](#pollresultsresponse).

**Errors** — `400` invalid/unknown option, poll ended, or multiple selections on
a single-choice poll; `401` not authenticated; `404` poll not found; `500`
internal error.

```bash
curl -sS -X PUT "$API/polls/$POLL_ID/vote" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"option_ids": ["222"]}' | python3 -m json.tool
```

## Close a poll

### `POST /polls/{poll_id}/close`

End a poll early, preventing further voting. Only the poll creator may close it,
and a live `messages.send` grant is required.

**Response `200 OK`** — the updated [PollResponse](#pollresponse) with
`is_ended: true` and an `ended_at` timestamp.

**Errors** — `400` poll already ended, `401` not authenticated, `403` caller is
not the creator or lacks channel send access, `404` poll not found, `500`
internal error.

```bash
curl -sS -X POST "$API/polls/$POLL_ID/close" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

## Delete a poll

### `DELETE /polls/{poll_id}`

Permanently delete a poll together with its options, votes, and voter records.
Only the creator may delete it, and a live `messages.send` grant is required.
Deleting a message that carries poll metadata also deletes its poll, so a
separate poll delete is not needed in that flow (see [Messages](messages.md)).

**Response `200 OK`**

```json
{ "success": true, "message": null }
```

**Errors** — `400` invalid poll ID, `401` not authenticated, `403` caller is
not the creator or lacks channel send access, `404` poll not found, `500`
internal error.

```bash
curl -sS -X DELETE "$API/polls/$POLL_ID" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

## Objects

### PollResponse

```json
{
  "id": "123456789012345678",
  "message_id": "234567890123456789",
  "question": "Which feature should we build next?",
  "created_by": "123456789012345678",
  "created_at": 1704067200000,
  "ends_at": 1704153600000,
  "ended_at": null,
  "allow_multiple_choice": false,
  "results_visibility": "always",
  "options": [
    { "id": "111", "poll_id": "123456789012345678", "text": "Voice", "position": 0, "vote_count": null },
    { "id": "222", "poll_id": "123456789012345678", "text": "Video", "position": 1, "vote_count": null }
  ],
  "total_votes": 42,
  "is_ended": false
}
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Poll ID. |
| `message_id` | string | Message the poll is attached to. |
| `question` | string | Poll question. |
| `created_by` | string | Creator user ID. |
| `created_at` | integer | Creation time (epoch ms). |
| `ends_at` | integer or null | Scheduled end time (epoch ms); `null` when no duration was set. |
| `ended_at` | integer or null | Actual end time (epoch ms) once closed/expired. |
| `allow_multiple_choice` | boolean | Whether multiple options may be selected. |
| `results_visibility` | string | `always`, `after_vote`, or `after_end`. |
| `options` | array of [PollOptionResponse](#polloptionresponse) | Options in position order; `vote_count` is always `null` on this object. |
| `total_votes` | integer or null | Distinct voters, or `null` when results are hidden from this viewer. |
| `is_ended` | boolean | Whether the poll has ended (closed or expired). |

### PollOptionResponse

```json
{ "id": "111", "poll_id": "123456789012345678", "text": "Voice", "position": 0, "vote_count": 12 }
```

| Field | Type | Description |
|---|---|---|
| `id` | string | Option ID. |
| `poll_id` | string | Poll ID. |
| `text` | string | Option text. |
| `position` | integer | Zero-based ordering position. |
| `vote_count` | integer or null | Vote count when results are visible; otherwise `null`. |

### PollResultsResponse

```json
{
  "poll": {
    "id": "123456789012345678",
    "message_id": "234567890123456789",
    "question": "Which feature should we build next?",
    "created_by": "123456789012345678",
    "created_at": 1704067200000,
    "ends_at": 1704153600000,
    "ended_at": null,
    "allow_multiple_choice": false,
    "results_visibility": "always",
    "options": [
      { "id": "111", "poll_id": "123456789012345678", "text": "Voice", "position": 0, "vote_count": null },
      { "id": "222", "poll_id": "123456789012345678", "text": "Video", "position": 1, "vote_count": null }
    ],
    "total_votes": 42,
    "is_ended": false
  },
  "options": [
    { "id": "111", "poll_id": "123456789012345678", "text": "Voice", "position": 0, "vote_count": 12 },
    { "id": "222", "poll_id": "123456789012345678", "text": "Video", "position": 1, "vote_count": 30 }
  ],
  "total_votes": 42,
  "user_voted": true,
  "user_votes": ["111"]
}
```

| Field | Type | Description |
|---|---|---|
| `poll` | [PollResponse](#pollresponse) | Poll metadata (its own option counts remain `null`). |
| `options` | array of [PollOptionResponse](#polloptionresponse) | Options with `vote_count` populated when results are visible, otherwise `null`. |
| `total_votes` | integer or null | Distinct voters, or `null` when results are hidden. |
| `user_voted` | boolean | Whether the authenticated user has voted. |
| `user_votes` | array of strings | Option IDs the authenticated user selected. |

## Field limits and defaults

Defaults come from the `polls` block of
[`src/config_defaults.py`](../../src/config_defaults.py). Every configured
value is clamped to a hard, non-overridable envelope in
[`src/core/polls/limits.py`](../../src/core/polls/limits.py): a deployment may
tighten a bound but cannot widen it.

| Rule | Default | Config key |
|---|---|---|
| Minimum options | `2` | `polls.min_options` |
| Maximum options | `10` | `polls.max_options` |
| Maximum question length | `300` | `polls.max_question_length` |
| Maximum option text length | `100` | `polls.max_option_length` |
| Duration range (hours) | `1`–`168` | `polls.min_duration_hours`, `polls.max_duration_hours` |
| Maximum options in a single vote | `10` | hard envelope ceiling |

Question and option text are stripped, length-checked, and rejected if they
contain control characters or HTML metacharacters; duplicate options that
differ only by case or padding are rejected. Vote `option_ids` are parsed as
snowflakes, de-duplicated, and capped. See the
[default configuration reference](../default-config.md) for deployment values.

## Permissions, scopes, and expiry

- There is no bearer-token scope string on poll endpoints: access is bearer or
  bot authentication plus channel permissions. Reads require a live
  `channels.view` grant; writes (create, vote, change, close, delete) require a
  live `messages.send` grant on the backing channel. DMs and group conversations
  are gated by participation only.
- Creation, early close, and deletion are restricted to the poll creator.
- `GET /polls/{poll_id}/voters` additionally requires the creator or the
  `admin.polls.view_voters` permission (see
  [`src/core/polls/manager/rosters.py`](../../src/core/polls/manager/rosters.py)).
- Expiry is enforced both lazily on read/vote and by a bounded periodic sweep
  (`polls.expiry_sweep_interval_seconds`) defined in
  [`src/api/poll_expiry.py`](../../src/api/poll_expiry.py). Ending a poll emits
  a `POLL_UPDATE` gateway event with no vote counts; clients refetch results
  with their own credentials.

## Rate limits

Poll endpoints have no dedicated per-route rate-limit decorator in
[`src/api/routes/polls.py`](../../src/api/routes/polls.py). Global, per-user,
and per-IP rate limits still apply; see [Rate limits](../rate-limits.md) and the
[REST API overview](README.md#rate-limits). A `429` response uses the limiter's
own shape (`message`, `retry_after`, `global`, `scope`) plus `X-RateLimit-*`
and `Retry-After` headers rather than the standard error envelope.

## Client guidance

1. After `POST` or `PUT` on `/vote`, use the returned
   [PollResultsResponse](#pollresultsresponse) as the source of truth.
2. Handle `400` for a duplicate vote, a closed poll, or a multiple-choice
   violation without retrying; switch to `PUT` when revising a vote.
3. Treat `409` on create as "this message already has a poll".
4. Check `is_ended` and `results_visibility` before rendering counts; a `null`
   `vote_count` or `total_votes` means results are hidden, not zero.
5. Keep IDs as strings end to end and treat timestamps as epoch milliseconds.

## Related sources

- [REST API overview](README.md) and [Authentication](authentication.md)
- [Messages](messages.md) (inline poll creation and message-delete cleanup)
- [Data types](../data-types.md), [Error handling](../errors.md), and
  [Rate limits](../rate-limits.md)
- Routes: [`src/api/routes/polls.py`](../../src/api/routes/polls.py); schemas:
  [`src/api/schemas/polls.py`](../../src/api/schemas/polls.py)
- Rules: [`src/core/polls/README.md`](../../src/core/polls/README.md),
  [`src/core/polls/limits.py`](../../src/core/polls/limits.py), and
  [`src/api/poll_expiry.py`](../../src/api/poll_expiry.py)
