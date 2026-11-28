# Feedback API

Submit product feedback and inspect the feedback system's availability and your
rate-limit state. This page documents the two routes implemented in
`src/api/routes/feedback.py`; the generated OpenAPI schemas are linked from the
[REST API reference](index.md).

## Conventions

**Base URL.** Every path below is relative to the API prefix
(`api.api_prefix`, default `/api/v1`), which `src/api/app.py` mounts around the
whole API router. Production: `https://api.plexichat.com/api/v1`. Local
development: `http://localhost:8000/api/v1`.

**Authentication.** Both endpoints require mandatory authentication through
`get_current_user` (`src/api/middleware/authentication.py`):

```
Authorization: Bearer <session-token>
```

No permission scope is checked beyond holding a valid session. Both handlers
call `require_user_token` (`src/api/routes/users/helpers.py`), so **bot tokens
are rejected with `403`** — use a user session token. See
[Authentication](authentication.md) for how to obtain one.

**Errors.** All errors use the standard envelope
(`src/api/middleware/error_handling.py`):

```json
{"error": {"code": 400, "message": "Request validation failed"}}
```

Request-validation failures are normalized to `400`, never `422`. See
[Error handling](../errors.md).

## Endpoints

| Method | Path | Summary |
| --- | --- | --- |
| `POST` | `/api/v1/feedback` | Submit a feedback entry. |
| `GET` | `/api/v1/feedback/status` | Read availability and your rate-limit counters. |

## Submit feedback

```
POST /api/v1/feedback
```

Creates a feedback entry for the authenticated user and returns `200 OK` with a
`FeedbackResponse`.

### Request body (`FeedbackCreate`)

| Field | Type | Required | Constraints |
| --- | --- | --- | --- |
| `content` | string | Yes | 10–2000 characters. LF (`\n`) and tab (`\t`) are allowed; other control characters and invisible/bidi formatting code points are rejected. |
| `category` | string or null | No | At most 50 characters, must match `^[a-z0-9_-]+$` and be one of the known categories below. |
| `rating` | integer or null | No | `1`–`5` inclusive. |

Known categories, from `KNOWN_FEEDBACK_CATEGORIES` in
`src/api/routes/feedback.py`:

`bug`, `feature`, `idea`, `suggestion`, `question`, `complaint`, `support`,
`general`, `other`, `feedback`.

The closed set is enforced by the route as well as by the schema: a value such
as `ui` or `feature_request` matches the pattern but is **not** accepted and
returns `400`. Omit `category` to leave it unset.

### Example request

```bash
curl -X POST https://api.plexichat.com/api/v1/feedback \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "content": "The new thread UI is much easier to use. Thanks!",
    "category": "feature",
    "rating": 5
  }'
```

### Response

`200 OK`, with a `FeedbackResponse`:

```json
{
  "id": "1234567890123456789",
  "message": "Thank you for your feedback!"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `id` | string | Snowflake ID of the new entry. `SnowflakeID` is built from an integer internally but always serializes as a decimal string (`src/api/schemas/common.py`). |
| `message` | string | Always `Thank you for your feedback!` on success. |

### Errors

| Status | `error.message` | When |
| --- | --- | --- |
| `400` | `Request validation failed`, `Invalid feedback category`, or `Invalid feedback content` | Schema validation failed, the category is unknown or malformed, or content is too long or contains disallowed characters. |
| `401` | Authentication error message | Missing, invalid, or expired session token. |
| `403` | `A user token is required for this endpoint` | The credential is a bot token. |
| `429` | `Too many feedback submissions. Please try again later.` | The per-user rate limit was exceeded. |
| `500` | `Internal server error` | Storage failed or an unexpected error occurred (5xx messages are sanitized). |
| `503` | `Feedback submission is currently disabled`, `Feedback system not initialized`, or `Feedback module not available` | Feedback is disabled in configuration, the core module has not been set up, or it could not be imported. |

Example rate-limit error:

```json
{
  "error": {
    "code": 429,
    "message": "Too many feedback submissions. Please try again later."
  }
}
```

## Get feedback status

```
GET /api/v1/feedback/status
```

Returns the current feedback configuration and the authenticated user's rate
limit counters. It takes no query parameters and no request body.

### Example request

```bash
curl -X GET https://api.plexichat.com/api/v1/feedback/status \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

### Response

`200 OK`, with a `FeedbackStatusResponse`:

```json
{
  "enabled": true,
  "submissions_this_hour": 2,
  "submissions_today": 5,
  "max_per_hour": 5,
  "max_per_day": 20,
  "can_submit": true
}
```

| Field | Type | Description |
| --- | --- | --- |
| `enabled` | boolean | Configured value of `feedback.enabled` (default `true`). |
| `submissions_this_hour` | integer | Entries counted in the user's hourly `POST /feedback` bucket. |
| `submissions_today` | integer | Entries counted in the user's daily `POST /feedback` bucket. |
| `max_per_hour` | integer | Configured `feedback.rate_limit.max_per_hour` (default `5`). |
| `max_per_day` | integer | Configured `feedback.rate_limit.max_per_day` (default `20`). |
| `can_submit` | boolean | `true` only when both counters are below their configured maxima. |

`can_submit` reflects the rate-limit counters only; it does **not** account for
`enabled`. Hide the feedback form when `enabled` is `false` or `can_submit` is
`false`.

### Errors

| Status | `error.message` | When |
| --- | --- | --- |
| `401` | Authentication error message | Missing, invalid, or expired session token. |
| `403` | `A user token is required for this endpoint` | The credential is a bot token. |
| `500` | `Internal server error` | The status lookup failed. |

## Rate limits

`POST /feedback` is rate limited per user through `src/core/ratelimit`, using
the route key `POST /feedback`. The limiter uses a fixed one-hour window with a
daily cap; the defaults are **5 submissions per hour** and **20 per day**
(`src/core/ratelimit/config.py`, `src/config_defaults.py`). The status endpoint
reports the values configured under `feedback.rate_limit.max_per_hour` and
`feedback.rate_limit.max_per_day`, which default to `5` and `20`.

Exceeding either limit returns `429`. The counters returned by
`GET /feedback/status` come from the same buckets that the submit route
charges, so a client can disable the submit button before hitting the limit.
See [Rate limits](../rate-limits.md) for the global layers that apply to all
API requests.
