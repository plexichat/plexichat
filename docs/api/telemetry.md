# Telemetry API

Telemetry has two surfaces:

- **Client ingestion** — endpoints that accept response-time measurements and Content Security Policy (CSP) violation reports. Authentication is optional for response times and absent for CSP reports.
- **Administration** — authenticated, permission-scoped endpoints for reading aggregated statistics, time-series history, and downloading exports.

**Base URL**: `https://api.plexichat.com/api/v1` (development: `http://localhost:8000/api/v1`).

The ingestion routes live in `src/api/routes/telemetry.py` and are mounted at the `/telemetry` router prefix. The admin routes live in `src/api/routes/admin/telemetry.py` and are mounted under the configurable admin path (`admin_ui.path`, default `/admin`). The API prefix is `/api/v1` by default (`src/config_defaults.py`).

Telemetry is **opt-in and disabled by default** (`telemetry.enabled: false`). When the module is disabled or not initialized, ingestion is accepted-but-dropped and admin reads/exports return empty results. Never put tokens, secrets, or message content into telemetry. See [Authentication](authentication.md), the [Admin API](admin.md), and [Errors](../errors.md) (validation failures are normalized to `400`, never `422`).

## Endpoint overview

| Method | Path | Authorization | Purpose |
|--------|------|---------------|---------|
| `POST` | `/api/v1/telemetry/response-times` | Optional bearer token | Submit a batch of client-observed response times |
| `POST` | `/api/v1/telemetry/csp-report` | None (browser callback) | Submit a CSP violation report |
| `GET` | `/api/v1/admin/telemetry/stats` | Admin token + `metrics.read` | Aggregated per-endpoint statistics |
| `GET` | `/api/v1/admin/telemetry/history` | Admin token + `metrics.read` | Time-bucketed latency history for one endpoint |
| `GET` | `/api/v1/admin/telemetry/export` | Admin token + `metrics.read` | Download statistics as JSON, CSV, or plain text |
| `POST` | `/api/v1/admin/telemetry/reset` | Admin token + `admin.telemetry.reset` | Clear all collected telemetry |

Admin paths use `admin_ui.path` (default `/admin`), so the full paths above assume the default. Every admin call also passes the host restriction and an admin bearer token that carries the named permission scope.

---

## Client ingestion

### Submit response times

```
POST /api/v1/telemetry/response-times
```

Records client-perceived performance measurements. The endpoint is rate-limited, enforces raw-body and batch-size caps, and anonymizes authenticated submitters.

**Authentication (optional).** If you send `Authorization: Bearer <token>`, the server derives a stable pseudonymous id and stores that instead of your raw user id (`_anonymize_client_id` in `src/api/routes/telemetry.py`):

```
client_id = "anon_" + SHA256("<salt>:<user_id>")[:32]
```

`<salt>` is the per-install `telemetry.client_hash_salt` (a random hex string generated in `src/config_defaults.py`). Without a token, `client_id` is `null`.

**Rate limiting.** The handler calls `ratelimit.acheck_rate_limit(ip_address=<client ip>, route="POST /telemetry", ...)`. The key is the trusted-proxy-aware client IP from `src.utils.net.get_client_ip`, falling back to the socket peer — two clients behind the same proxy do not share a bucket. The `POST /telemetry` bucket (`src/core/ratelimit/config.py`) is an IP-scoped token bucket:

| Setting | Source | Default |
|---------|--------|---------|
| Requests per window | `telemetry.rate_limit.max_per_minute` | 10 |
| Window | fixed in code | 60 seconds |
| Burst | `telemetry.rate_limit.burst` | 5 |
| Hourly limit | `telemetry.rate_limit.max_per_hour` | 600 |

Exceeding the limit returns `429` with the message `Telemetry submission rate limit exceeded`.

**Raw-body cap.** Before validation, the handler streams the body through `read_body_capped(request, _MAX_TELEMETRY_BODY_BYTES)`, where `_MAX_TELEMETRY_BODY_BYTES = 256 * 1024` (256 KiB). Oversized flushes return `413`; this check runs before the broad exception handler so it is never swallowed as a soft failure.

**Request body** — `TelemetrySubmission` (`src/api/schemas/telemetry.py`):

| Field | Type | Required | Constraints | Description |
|-------|------|----------|-------------|-------------|
| `entries` | array of `ResponseTimeEntry` | Yes | length 1–100 | The measurements to submit |

Each `ResponseTimeEntry`:

| Field | Type | Required | Constraints | Description |
|-------|------|----------|-------------|-------------|
| `endpoint` | string | Yes | max 255 chars | Route being measured. It is checked against live route templates at storage time (see Cardinality below). |
| `method` | string | Yes | max 10 chars | HTTP method. |
| `response_time_ms` | float | Yes | `0 … 86,400,000`, finite | Client-observed latency in **milliseconds** (upper bound is 24 hours). `NaN`/`Infinity` are rejected. |
| `status_code` | integer or string | Yes | — | HTTP status returned. |
| `db_queries` | integer | No | `0 … 1,000,000`, default `0` | DB queries issued for the request. |
| `db_time_ms` | float | No | `0 … 86,400,000`, default `0.0`, finite | Time spent in DB queries, in ms. |
| `timestamp` | integer | No | `0 … SNOWFLAKE_MAX`, default `null` | Measurement time in **Unix milliseconds**. Omit or set `null` to let the core use server-receive time. |

Both `TelemetrySubmission` and `ResponseTimeEntry` set `extra="forbid"`: unknown keys (e.g. a typo like `usr_id`) are rejected as validation errors rather than silently dropped. Validation errors are returned as `400` with the standard envelope, never `422` — see [Errors](../errors.md).

The handler maps every field except `timestamp` into the core format; `timestamp` is forwarded only when it is not `null`, so the core can default it to server-now (`src/api/routes/telemetry.py`, `src/core/telemetry/__init__.py`).

#### Example request

```bash
curl -sS -X POST https://api.plexichat.com/api/v1/telemetry/response-times \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer YOUR_SESSION_TOKEN' \
  -d '{
    "entries": [
      {
        "endpoint": "/api/v1/channels/123/messages",
        "method": "GET",
        "response_time_ms": 142.5,
        "status_code": 200,
        "db_queries": 3,
        "db_time_ms": 18.2,
        "timestamp": 1704067200000
      },
      {
        "endpoint": "/api/v1/users/@me",
        "method": "GET",
        "response_time_ms": 45.0,
        "status_code": 200
      }
    ]
  }'
```

The `Authorization` header is optional; remove it to submit anonymously with `client_id: null`.

**Response** — `200 OK`, `TelemetryResponse`:

```json
{
  "accepted": 2,
  "message": "Successfully accepted 2 telemetry entries"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `accepted` | int | Number of entries accepted (0 when the module is unavailable or recording failed). |
| `message` | string | Human-readable status. |

When telemetry is disabled or not initialized, the submission is dropped quietly (logged at `DEBUG`, not `ERROR`):

```json
{ "accepted": 0, "message": "Telemetry module not available" }
```

Delivery is best-effort: an exception during recording is logged with `exc_info` and the handler still returns `200`; a failure in the outer handler returns `200` with `accepted: 0` and `message: "Telemetry processing failed"`. The client should not treat a non-fatal telemetry response as an application error.

**Errors**

| Status | Condition |
|--------|-----------|
| `400` | Validation failure (e.g. more than 100 entries, negative `response_time_ms`, a non-finite float, or an unknown field). |
| `413` | Raw body exceeds 256 KiB. |
| `429` | Rate limit exceeded (`Telemetry submission rate limit exceeded`). |
| `500` | Not returned by this handler — exceptions are caught and converted to a `200` with `accepted: 0`. |

**Cardinality and retention.** At ingestion the core allowlists endpoints against the templates of live `APIRoute` objects; anything that does not match collapses into an `_other` overflow bucket, bounding cardinality. Storage is additionally bounded by `telemetry.max_distinct_endpoints` (default 500) and `telemetry.max_total_rows` (default 100,000); percentile computation samples at most `telemetry.percentile_sample_rows` (default 25,000) rows. A background cleanup sweep removes rows older than `telemetry.retention_days` (default 30) on application start (`src/api/app.py`, `src/core/telemetry/__init__.py`).

### Submit CSP violation report

```
POST /api/v1/telemetry/csp-report
```

Handles browser-generated CSP violation reports. The endpoint is unauthenticated and accepts `application/csp-report` or `application/json`.

**Body size.** The raw body is streamed with a hard cap of `_MAX_CSP_REPORT_BYTES = 64 * 1024` (64 KiB) because `Content-Length` may be absent or forged with chunked encoding. Exceeding it returns `413` with the detail `CSP report exceeds the maximum size`. A body that is not valid JSON is stored as `{"raw": "<decoded body>"}`.

**Redaction before logging.** `_sanitize_csp_report` (`src/api/routes/telemetry.py`) recursively sanitizes the parsed report:

- Any string whose lowercased key is `referrer`, `source-file`, or `source_file`, or ends with `-uri` or `-url`, has its fragment (`#…`) and query (`?…`) stripped and is then made log-safe.
- Every string value is truncated to `_MAX_CSP_URI_CHARS` (512) characters and has C0/DEL control characters escaped as `\xNN` so a single report cannot forge extra log lines.
- Nested objects and arrays are sanitized recursively.
- The resulting JSON dump is capped at `_MAX_CSP_LOG_CHARS` (4,096) characters before it reaches the logger.

The log line is:

```
CSP report received from <ip>: <redacted json>
```

`<ip>` is the raw socket peer (`request.client.host`). The **unsanitized** report and that IP are additionally forwarded to `telemetry.record_csp_violation(report, client_ip)` only when the telemetry module is enabled, initialized, and exposes that method; otherwise the report is only logged.

**Response.** `204 No Content` for accepted reports, including malformed reports or when telemetry is disabled. Oversized reports and reports exceeding the JSON depth/width limits are rejected with `413`. Other exceptions are logged at `ERROR` and never returned to the browser.

#### Example

A browser sends this automatically when a policy is violated (configure the header with `report-uri /api/v1/telemetry/csp-report`):

```http
POST /api/v1/telemetry/csp-report HTTP/1.1
Content-Type: application/csp-report

{
  "csp-report": {
    "document-uri": "https://app.plexichat.com/settings?token=secret",
    "referrer": "https://app.plexichat.com/",
    "blocked-uri": "https://evil.example.com/script.js?x=1",
    "violated-directive": "script-src 'self'"
  }
}
```

What reaches the log (query strings removed, so embedded tokens are not persisted):

```json
{
  "csp-report": {
    "document-uri": "https://app.plexichat.com/settings",
    "referrer": "https://app.plexichat.com/",
    "blocked-uri": "https://evil.example.com/script.js",
    "violated-directive": "script-src 'self'"
  }
}
```

---

## Administration

All admin telemetry routes (`src/api/routes/admin/telemetry.py`) first call `check_host_restriction(request)` and then `require_admin_permission(request, scope)`. The read/export endpoints require the documented `metrics.read` scope; the destructive reset requires `admin.telemetry.reset`. An authenticated admin lacking the scope receives `403`. When the telemetry module is not set up, these endpoints degrade to empty results rather than failing.

### Get aggregated stats

```
GET /api/v1/admin/telemetry/stats
```

Requires `metrics.read`. Query parameters:

| Parameter | Type | Default | Constraints |
|-----------|------|---------|-------------|
| `hours` | int | `24` | 1–8760 |
| `endpoint` | string | none | max 256 chars; filters to one endpoint |
| `source` | string | none | max 64 chars; `server` restricts to server-originated samples, otherwise all |

Response: `TelemetryStatsResponse` with `stats` (array of `TelemetryEndpointStat`) and `source` (the applied filter, or `"all"`). If telemetry is not set up, `stats` is empty. Endpoint strings are returned verbatim — they are not URL-decoded again, which would corrupt literal `%` sequences and merge distinct endpoints.

`TelemetryEndpointStat` fields:

| Field | Type | Notes |
|-------|------|-------|
| `endpoint` | string | Endpoint path |
| `method` | string | HTTP method |
| `count` | int | Request count |
| `avg_ms` | float | Average latency, ms (2 decimals) |
| `min_ms` | float or null | Minimum latency, ms (2 decimals) |
| `max_ms` | float or null | Maximum latency, ms (2 decimals) |
| `p50_ms` | float or null | 50th percentile, ms (2 decimals) |
| `p95_ms` | float | 95th percentile, ms (2 decimals) |
| `p99_ms` | float or null | 99th percentile, ms (2 decimals) |
| `error_rate` | float | Error percentage (2 decimals) |
| `error_count` | int | Total error count |
| `avg_queries` | float or null | Average DB queries per request (1 decimal) |
| `avg_query_time_ms` | float or null | Average DB time per request, ms (2 decimals) |

### Get latency history

```
GET /api/v1/admin/telemetry/history
```

Requires `metrics.read`. Query parameters:

| Parameter | Type | Default | Constraints |
|-----------|------|---------|-------------|
| `endpoint` | string | required | max 256 chars |
| `method` | string | `GET` | max 16 chars; uppercased before lookup |
| `hours` | int | `24` | 1–8760 |
| `bucket_minutes` | int | `5` | 1–1440 |

Response: `TelemetryHistoryResponse` with a `history` array of buckets (`{timestamp, avg_ms, count, error_count}`), where `timestamp` is the bucket start in Unix milliseconds. If telemetry is not set up, `history` is empty.

### Export statistics

```
GET /api/v1/admin/telemetry/export
```

Requires `metrics.read`. Query parameters: `format` (`json`, `csv`, or `txt`; default `json`) and `hours` (1–8760, default 24). The response is a file download with a UTC ISO-8601 timestamp in the `Content-Disposition` filename. An unsupported `format` returns `400`; a disabled telemetry module yields an empty export rather than a `500`.

- **JSON** (`application/json`): `{ "export_time": "<UTC ISO-8601>", "hours": 24, "stats": [ TelemetryEndpointStat, ... ] }`.
- **CSV** (`text/csv`) columns: `Endpoint, Method, Hits, Avg Latency (ms), P95 Latency (ms), Avg Queries, Avg DB Time (ms), Error Rate %`.
- **TXT** (`text/plain`): a `Plexichat Telemetry Export` header, the time window, and fixed-width rows (endpoint truncated to 50 characters).

**CSV formula neutralization.** Endpoint strings are untrusted ingest data, so every text cell is rendered by `_csv_cell` as a literal, never a spreadsheet formula: if the raw cell or its first non-whitespace character begins with `=`, `+`, `-`, `@`, a tab, or a carriage return, the cell is prefixed with a single quote (`'`). `None` becomes an empty string, and booleans are rendered empty. This prevents a crafted endpoint from being evaluated as a formula when an administrator opens the CSV.

### Reset collected telemetry

```
POST /api/v1/admin/telemetry/reset
```

Requires `admin.telemetry.reset` (a destructive scope, deliberately separate from `metrics.read`). Clears all stored telemetry and returns `TelemetryResetResponse`: `{ "success": true, "deleted_count": 0 }` (or `{ "success": false, "deleted_count": 0 }` when telemetry is not set up).

### Examples

```bash
# Aggregated stats for the last 24 hours
curl -sS -H 'Authorization: Bearer ADMIN_SESSION_TOKEN' \
  'https://api.plexichat.com/api/v1/admin/telemetry/stats?hours=24'

# Latency history for one endpoint, 15-minute buckets
curl -sS -H 'Authorization: Bearer ADMIN_SESSION_TOKEN' \
  'https://api.plexichat.com/api/v1/admin/telemetry/history?endpoint=%2Fapi%2Fv1%2Fusers%2F%40me&method=GET&hours=24&bucket_minutes=15'

# Download a neutralized CSV export
curl -sS -OJ -H 'Authorization: Bearer ADMIN_SESSION_TOKEN' \
  'https://api.plexichat.com/api/v1/admin/telemetry/export?format=csv&hours=24'
```

---

## Configuration reference

Defaults from `src/config_defaults.py` and `src/core/ratelimit/config.py`:

| Key | Default | Meaning |
|-----|---------|---------|
| `telemetry.enabled` | `false` | Master opt-in switch for the telemetry module |
| `telemetry.rate_limit.max_per_minute` | `10` | Ingestion requests per 60-second window |
| `telemetry.rate_limit.burst` | `5` | Token-bucket burst allowance |
| `telemetry.rate_limit.max_per_hour` | `600` | Hourly ingestion ceiling |
| `telemetry.retention_days` | `30` | Age at which the cleanup sweep deletes rows |
| `telemetry.max_distinct_endpoints` | `500` | Distinct endpoint-key cap |
| `telemetry.max_total_rows` | `100,000` | Hard cap on stored rows |
| `telemetry.percentile_sample_rows` | `25,000` | Row sample cap for percentile queries |
| `telemetry.client_hash_salt` | random per install | Salt used to pseudonymize user ids |

## Client guidance

- Batch measurements and flush periodically; do not send one request per measured operation.
- Omit `timestamp` unless your clock is reliable; when you set it, use Unix **milliseconds**.
- Send only the fields documented above — unknown fields are rejected.
- Never include secrets, tokens, or message content in telemetry.
- Treat delivery as best-effort and non-blocking; do not retry on failure.
- You do not call the CSP endpoint directly — the browser does. Include `report-uri /api/v1/telemetry/csp-report` in your `Content-Security-Policy` header.
- Admin consumers need an admin bearer token carrying `metrics.read` for reads/export and `admin.telemetry.reset` to reset.
