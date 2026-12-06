# Reports API

Report a message or a user for moderator review. A submission creates a
moderation-queue entry; it does not by itself apply a moderation action.
Moderators list, review, and resolve reports through the Admin API.

All product routes in this document are relative to the API base URL described
in the [API index](index.md):

```
https://api.plexichat.com/api/v1
```

For local development use `http://localhost:8000/api/v1`. The examples below
spell out the full URL.

Authenticate with a session token in `Authorization: Bearer <session-token>`
(see [Authentication](authentication.md)). Every report route is bound to a
human account and calls `require_user_token`: a bot credential is rejected with
`403 {"error": {"code": 403, "message": "A user token is required for this endpoint"}}`.
The admin list and review routes additionally require an admin session with the
scope listed for each route.

## Surface map

Reports are served by three routers, which is why the paths differ:

*   The core reports router is mounted with no extra prefix, so its submission
    routes live under `/api/v1/reports`.
*   The feature-expansion reports router is mounted under `/features`, so the
    enhanced submission, status update, and detail routes live under
    `/api/v1/features/reports`.
*   Admin listing and review routes are mounted under the configurable admin
    base (`admin_ui.path`, default `/admin`), i.e. `/api/v1/admin/...`.

| Method | Path | Purpose | Access |
| --- | --- | --- | --- |
| `POST` | `/reports/messages` | Report a message (legacy). | User token |
| `POST` | `/reports/users` | Report a user (legacy). | User token |
| `POST` | `/features/reports/enhanced` | Report a message or user with priority and evidence URLs. | User token |
| `PATCH` | `/features/reports/{report_id}/status` | Move a report through its lifecycle. | Admin, `reports.action` |
| `GET` | `/features/reports/{report_id}` | Read one report. | Reporter, or admin with `reports.read` |
| `GET` | `/admin/reports` | List enhanced reports. | Admin, `reports.read` |
| `GET` | `/admin/reports/counts` | Enhanced report counts by status. | Admin, `reports.read` |
| `GET` | `/admin/message-reports` | List message reports. | Admin, `reports.read` |
| `GET` | `/admin/user-reports` | List user reports. | Admin, `reports.read` |
| `POST` | `/admin/message-reports/{report_id}/review` | Resolve a message report. | Admin, `reports.action` |
| `POST` | `/admin/user-reports/{report_id}/review` | Resolve a user report. | Admin, `reports.action` |

The paths in the table omit the `/api/v1` prefix shown in the base URL above.

## Categories, reasons, priorities, and statuses

*   `reason` is free-form text, not a fixed enumeration. It is required and is
    `1`–`500` characters on the two legacy routes and `1`–`1000` characters on
    the enhanced route. Control characters are rejected.
*   `category` is a closed set of lowercase, case-sensitive values:
    `harassment`, `spam`, `inappropriate`, `illegal`, `hate_speech`, `threats`,
    `impersonation`, `other`. It defaults to `other`; any other value is
    rejected with `400`.
*   `priority` is accepted only by the enhanced route: `low`, `medium`, `high`,
    or `critical`, defaulting to `medium`.
*   A report created by the enhanced route starts at `status: open`. Valid
    lifecycle statuses are `open`, `investigating`, `resolved`, `dismissed`, and
    `escalated`. Legacy `message_reports` and `user_reports` rows start at
    `pending` and are moved by the admin review endpoints.

## Rate limits, idempotency, and privacy

*   Each submission surface is throttled per user to **10 reports per rolling
    60 seconds** (cache keys `reports:submit:<user_id>` and
    `reports:enhanced:<user_id>`). Exceeding the limit returns `429` with message `Too many reports submitted. Please slow down.` (source: `src/api/routes/reports.py::_check_report_rate_limit`); if the
    rate-limit store is unavailable the API fails closed with `503`.
*   You cannot report your own message or your own account; this returns `400`.
*   Only one active report per reporter and target is kept. The enhanced route
    enforces this with a partial unique index on
    `(reporter_id, report_type, target_id)` where `status` is `open` or
    `investigating`; the legacy routes check for an existing open report. A
    duplicate returns `200` with the existing `report_id` and the message
    `Report already submitted` instead of creating another queue entry.
*   Message reports verify that the message is visible to you. If the messaging
    backend is unavailable the API returns `503`; if the message cannot be found
    or viewed it returns `400`. A bounded, control-character-free plaintext
    preview (at most 500 characters) is stored for moderation, and attachments
    that carry checksums also create media hash reports so the file itself can
    be blocked.
*   For message reports, `channel_id` and `server_id` are moderation context, not
    trusted input. Supplied values are validated for format but never persisted:
    the values stored are derived from the server-side conversation the message
    lives in, and both are `null` when that context cannot be resolved (for
    example, in a DM).
*   Submitting a report does not imply an immediate moderation action. Show a
    privacy-conscious success message and do not promise a specific outcome.

## Report a message (legacy)

```
POST /api/v1/reports/messages
```

### Request body

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `message_id` | string | Yes | Snowflake ID of the message to report. |
| `channel_id` | string | Yes | Snowflake ID of the containing channel (validated for format; the stored moderation context is resolved server-side). |
| `reason` | string | Yes | `1`–`500` characters. |
| `category` | string | No | One of the categories above. Default `other`. |
| `details` | string | No | Additional details, max `2000` characters. |
| `server_id` | string | No | Snowflake ID of the server, if applicable (not persisted from the request). |

### Example request

```bash
curl -X POST https://api.plexichat.com/api/v1/reports/messages \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "message_id": "123456789012345678",
    "channel_id": "234567890123456789",
    "reason": "Repeated unsolicited links",
    "category": "spam",
    "details": "Several identical links posted in a row"
  }'
```

### Response

`200 OK`

```json
{
  "success": true,
  "report_id": "123456789012345679",
  "message": "Report submitted successfully"
}
```

When an identical open report already exists:

```json
{
  "success": true,
  "report_id": "123456789012345679",
  "message": "Report already submitted"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `success` | boolean | Whether the report was accepted. |
| `report_id` | string | Snowflake ID of the new or existing report. |
| `message` | string | Human-readable status message. |

### Errors

| Status | Description |
| --- | --- |
| `400` | Invalid ID format, invalid category, cannot report your own message, message not found or not accessible, or an oversized payload. |
| `401` | Not authenticated. |
| `403` | A user token is required (bot token). |
| `429` | Too many reports submitted. Please slow down. |
| `500` | Internal server error. |
| `503` | Report submission temporarily unavailable (messaging or rate-limit backend unavailable). |

## Report a user (legacy)

```
POST /api/v1/reports/users
```

The reported user must exist, and you cannot report yourself.

### Request body

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `user_id` | string | Yes | Snowflake ID of the user to report. |
| `reason` | string | Yes | `1`–`500` characters. |
| `category` | string | No | One of the categories above. Default `other`. |
| `details` | string | No | Additional details, max `2000` characters. |
| `evidence_message_ids` | array of strings | No | Snowflake IDs of supporting messages. At most `20` entries. |

### Example request

```bash
curl -X POST https://api.plexichat.com/api/v1/reports/users \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "234567890123456789",
    "reason": "Targeted harassment",
    "category": "harassment",
    "evidence_message_ids": ["345678901234567890"]
  }'
```

### Response

`200 OK`, with the same `ReportResponse` shape as the message route:

```json
{
  "success": true,
  "report_id": "123456789012345680",
  "message": "Report submitted successfully"
}
```

### Errors

| Status | Description |
| --- | --- |
| `400` | Invalid user ID, invalid category, cannot report yourself, reported user not found, invalid evidence message ID, or an oversized payload. |
| `401` | Not authenticated. |
| `403` | A user token is required (bot token). |
| `429` | Too many reports submitted. Please slow down. |
| `500` | Internal server error. |
| `503` | Report submission temporarily unavailable (database or rate-limit backend unavailable). |

## Submit an enhanced report

```
POST /api/v1/features/reports/enhanced
```

This route supports both `message` and `user` targets and adds priority and
evidence URLs. For a message target the message must be visible to you; for a
user target the account must exist; self-reports are rejected in both cases.
Evidence URLs must be public `http` or `https` URLs. They are rejected if they
contain credentials or a literal backslash in the authority, or if they resolve
to loopback, link-local, private, multicast, reserved, CGNAT, or unspecified
addresses (an SSRF guard). Any unsafe URL rejects the whole report, and the
rejected URL is not reflected in the error body.

### Request body

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `target_type` | string | Yes | `message` or `user`. |
| `target_id` | string | Yes | Snowflake ID of the reported message or user. |
| `reason` | string | Yes | `1`–`1000` characters. |
| `category` | string | No | One of the categories above. Default `other`. |
| `priority` | string | No | `low`, `medium`, `high`, or `critical`. Default `medium`. |
| `details` | string | No | Additional details, max `2000` characters. |
| `evidence_urls` | array of strings | No | At most `5` public evidence URLs, each at most `2048` characters. |
| `channel_id` | string | No | Channel ID for message reports (validated, not persisted). |
| `server_id` | string | No | Server ID for message reports (validated, not persisted). |

### Example request

```bash
curl -X POST https://api.plexichat.com/api/v1/features/reports/enhanced \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "target_type": "message",
    "target_id": "123456789012345678",
    "reason": "Hate speech in message",
    "category": "hate_speech",
    "priority": "high",
    "channel_id": "234567890123456789",
    "evidence_urls": ["https://example.com/screenshot.png"]
  }'
```

### Response

`200 OK`

```json
{
  "success": true,
  "report_id": "123456789012345681",
  "status": "open",
  "priority": "high"
}
```

When a report for the same reporter, target type, and target is already `open`
or `investigating`, the stored status and priority are returned (never echoed
from the request):

```json
{
  "success": true,
  "report_id": "123456789012345681",
  "status": "open",
  "priority": "high",
  "message": "Report already submitted"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `success` | boolean | Whether the report was accepted. |
| `report_id` | string | Snowflake ID of the new or existing report. |
| `status` | string | Persisted status (`open` for a new report). |
| `priority` | string | Persisted priority. |
| `message` | string | Present only for a duplicate submission. |

### Errors

| Status | Description |
| --- | --- |
| `400` | Invalid `target_type`, category, priority, evidence URL, or ID; cannot report your own content; message or user not found. |
| `401` | Not authenticated. |
| `403` | A user token is required (bot token). |
| `429` | Too many reports submitted. Please slow down. |
| `500` | Internal server error. |
| `503` | Report submission temporarily unavailable (database or rate-limit backend unavailable). |

## Update report status

```
PATCH /api/v1/features/reports/{report_id}/status
```

Requires admin membership **and** the `reports.action` permission; admin
membership alone returns `403`. The route is bound to a human account, so a bot
token is also rejected. A non-admin receives `403` before request validation,
and a missing report receives `404` only after validation succeeds.

### Path parameters

| Parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `report_id` | string | Yes | Snowflake ID of the report. |

### Request body

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `status` | string | Yes | `open`, `investigating`, `resolved`, `dismissed`, or `escalated`. |
| `priority` | string | No | Updated priority (`low`, `medium`, `high`, `critical`). |
| `assigned_to` | string | No | Snowflake ID of the admin to assign. |
| `admin_notes` | string | No | Admin notes, max `2000` characters. |
| `resolution` | string | No | Resolution description, max `2000` characters. |

Only fields you include change: the update is a static, fully parameterized SQL
statement that uses `COALESCE` for every optional column. Setting `status` back
to `open` clears `resolution`, `resolved_at`, `resolved_by`, `escalated_at`,
`reviewed_at`, and `reviewed_by`, while keeping `priority`, `assigned_to`, and
`admin_notes`. The reviewing statuses (`investigating`, `resolved`, `dismissed`,
`escalated`) set `reviewed_at` and `reviewed_by`; supplying `resolution` sets
`resolved_at` and `resolved_by`; `escalated` also sets `escalated_at`.

### Example request

```bash
curl -X PATCH https://api.plexichat.com/api/v1/features/reports/123456789012345681/status \
  -H "Authorization: Bearer YOUR_ADMIN_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "investigating",
    "priority": "high",
    "assigned_to": "234567890123456789",
    "admin_notes": "Reviewing evidence"
  }'
```

### Response

`200 OK`

```json
{
  "success": true,
  "report_id": "123456789012345681",
  "status": "investigating"
}
```

### Errors

| Status | Description |
| --- | --- |
| `400` | Invalid report ID, status, or priority. |
| `401` | Not authenticated. |
| `403` | Admin membership with the `reports.action` permission required (or a bot token). |
| `404` | Report not found. |
| `500` | Database not available or internal error. |

## Get report details

```
GET /api/v1/features/reports/{report_id}
```

You can read a report if you are its reporter (matched by a strict, canonical
ID comparison) or if you are an admin with the `reports.read` permission. Admin
membership without that permission is not enough. The endpoint looks in the
unified `reports` table first, then falls back to the legacy `message_reports`
and `user_reports` tables.

Reporters receive a safe projection that omits `admin_notes`, `reviewed_by`,
`reviewed_at`, `action_taken`, `resolution`, `resolved_by`, `assigned_to`, and
`escalated_at`. Admins with `reports.read` receive the full record. For both
audiences, free-text and evidence columns are scrubbed for secrets at read time
(see [Secret redaction at read](#secret-redaction-at-read)).

### Path parameters

| Parameter | Type | Required | Description |
| --- | --- | --- | --- |
| `report_id` | string | Yes | Snowflake ID of the report. |

### Example request

```bash
curl -X GET https://api.plexichat.com/api/v1/features/reports/123456789012345681 \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`

```json
{
  "report": {
    "id": "123456789012345681",
    "reporter_id": "123456789012345678",
    "report_type": "message",
    "target_id": "123456789012345678",
    "reason": "Repeated unsolicited links",
    "status": "open",
    "priority": "medium",
    "created_at": 1704067200000
  }
}
```

Numeric (snowflake) values are returned as strings. The exact set of columns
depends on which of the three report tables the row came from.

### Errors

| Status | Description |
| --- | --- |
| `401` | Not authenticated. |
| `403` | You are not the reporter and are not an admin with `reports.read` (or a bot token). |
| `404` | Report not found. |
| `500` | Database not available or internal error. |

## Admin list and resolve endpoints

These routes live under the admin base (`/api/v1/admin` by default) and require
an admin session with the stated scope. See the [Admin API](admin.md) for the
full admin surface, including the hash-report and blocked-content routes.

| Scope | Meaning |
| --- | --- |
| `reports.read` | View report queues and counts. |
| `reports.action` | Take action on reports (review/resolve, status changes). |
| `reports.*` | Full report management; covers both of the above. |

### List reports

| Method | Path | Query parameters | Response |
| --- | --- | --- | --- |
| `GET` | `/admin/reports` | `status_filter`, `limit` (1–100, default 50), `offset` | `{ "items": [...], "total": n, "has_more": bool }` |
| `GET` | `/admin/reports/counts` | — | Counts per status plus `total`. |
| `GET` | `/admin/message-reports` | `status_filter`, `limit` (1–200, default 50), `offset` | Array of message-report rows. |
| `GET` | `/admin/user-reports` | `status_filter`, `limit` (1–200, default 50), `offset` | Array of user-report rows. |

All list routes require `reports.read`. The enhanced report page is cached for
a short window (about two seconds) after the scope gate has run.

```bash
curl -X GET "https://api.plexichat.com/api/v1/admin/reports?status_filter=open&limit=25" \
  -H "Authorization: Bearer YOUR_ADMIN_SESSION_TOKEN"
```

Message-report rows include `id`, `message_id`, `channel_id`, `server_id`,
`reporter_id`, `reported_user_id`, `reason`, `category`, `details`,
`message_content`, `status`, `reported_at`, `reviewed_at`, `reviewed_by`,
`admin_notes`, and `action_taken`. User-report rows include `id`,
`reported_user_id`, `reporter_id`, `reason`, `category`, `details`,
`evidence_message_ids`, `status`, `reported_at`, `reviewed_at`, `reviewed_by`,
`admin_notes`, and `action_taken`. Identifiers are strings and timestamps are
epoch milliseconds.

### Resolve reports

```
POST /api/v1/admin/message-reports/{report_id}/review
POST /api/v1/admin/user-reports/{report_id}/review
```

Both require `reports.action`. The report must exist or the endpoint returns
`404`.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `action` | string | Yes | `action`, `dismiss`, or `review`. |
| `notes` | string | No | Reviewer notes, max `2000` characters. |

```bash
curl -X POST https://api.plexichat.com/api/v1/admin/user-reports/123456789012345680/review \
  -H "Authorization: Bearer YOUR_ADMIN_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action": "dismiss", "notes": "Insufficient evidence"}'
```

`200 OK` returns `{ "success": true, "action": "dismiss" }`.

## Secret redaction at read

Report text and evidence columns can contain pasted credentials. Both the
admin enhanced report list and the detail endpoint run the shared
`redact_secrets` scrubber on these columns **at read time**, so a token in an
older row — including one pasted into an evidence URL query string — is still
`[REDACTED]` before it reaches an authorized reviewer. The scrubbing applies to
both admins and reporters; it is in addition to the reporter-only field
projection described above. Write-time validation rejects control characters
and unsafe URLs, but read-time scrubbing is the guarantee that stored content
is never returned verbatim.

## Related endpoints

*   [Messages](messages.md) — Message contents and moderation context.
*   [Admin API](admin.md) — Admin report queues, counts, and review routes.
*   [Authentication](authentication.md) — Session tokens and admin scopes.
