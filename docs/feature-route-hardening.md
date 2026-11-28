# Feature-route hardening

This guide documents the boundary validation and error-handling contract of the feature-expansion routes under `src/api/routes/features/`. It describes the behavior implemented in the committed source: identifier parsing, the error envelope, per-surface URL and payload checks, and the database row projections.

The code is the source of truth. When a rule here changes, update the route and this page in the same change.

## Scope and route layout

`src/api/routes/features/__init__.py` assembles `feature_expansion_router` from the individual modules. `create_api_router()` in `src/api/routes/__init__.py` mounts that router at `/features`, and `src/api/app.py` mounts the API router at `config.api_prefix` (default `/api/v1`, `src/api/config.py`). The effective base path for the routes in this guide is `/api/v1/features`.

| Module | Route | Purpose |
| --- | --- | --- |
| `reports.py` | `POST /reports/enhanced` | Submit a report with evidence links |
| `reports.py` | `PATCH /reports/{report_id}/status` | Admin status/priority/assignment update |
| `reports.py` | `GET /reports/{report_id}` | Report detail |
| `voice.py` | `POST /voice-messages` | Send voice metadata as JSON |
| `voice.py` | `POST /voice-messages/upload` | Upload voice audio as multipart |
| `onboarding.py` | `GET /onboarding/presets` | List preset names and step definitions |
| `onboarding.py` | `POST /onboarding/apply-preset` | Apply a preset to a server |
| `audit_logs.py` | `GET /users/@me/audit-logs` | Audit entries for servers you may view |

Every route in this group calls `require_user_token` and therefore needs a user access token; bot tokens are not accepted. Send it as `Authorization: Bearer <token>`.

```bash
export TOKEN='<your-user-token>'
BASE="${BASE:-http://localhost:8000/api/v1/features}"
```

## Identifiers

Feature routes parse identifiers with `parse_id` from `src/api/routes/features/common.py` (also imported as `legacy_parse_id` in `voice.py`). The rule is deliberately stricter than `int()`:

- The value must be a positive ASCII decimal string: `[0-9]+` after stripping surrounding whitespace. Signs, decimal points, Unicode digit homoglyphs (`١٢٣`), PEP 515 separators (`1_2`), booleans, and floats are rejected.
- `parse_id` delegates the range check to `src/core/security/hardening/numbers.py` (`parse_id` / `bounded_int`), so the accepted range is `1 .. 2**63-1` (`SNOWFLAKE_MAX`) with a 4096-digit input cap.
- Path and query parameters typed `SnowflakeIDParam` (`src/api/schemas/common.py`) apply the same snowflake ceiling, so a 64-bit id is not routed through a JavaScript `number` in generated clients.

A rejection raises the standard 400 error with a client-safe message:

```json
{"error": {"code": 400, "message": "Invalid server ID"}}
```

```bash
# 400 — zero is not a valid id
curl -sS -X POST "$BASE/onboarding/apply-preset" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"server_id":"0","preset":"community"}'
```

## Error envelope

`src/api/middleware/error_handling.py` renders failures as:

```json
{"error": {"code": 400, "message": "Request validation failed"}}
```

Key points:

- `RequestValidationError` is mapped to **400**, not 422, both in the middleware and in the registered exception handler.
- Mapped exception classes receive stable generic messages (`GENERIC_ERROR_MESSAGES` / `_FALLBACK_MESSAGE_BY_STATUS`). The original exception text, which can contain SQL, file paths, or configuration values, is logged server-side and never echoed to clients.
- 5xx responses use `Internal server error` unless the request is a valid internal self-test request. Raw detail requires `api.debug` **and** a localhost peer with the `X-Plexichat-Internal-Secret` header (`_debug_detail_allowed`).
- `SecurityRejection` is mapped to 400 with a stable `reason` code; the detail, which may contain a resolved internal address, stays in the log.
- Validation error logs redact the `input` and `ctx` fields, so a rejected password, token, or 2FA code is not persisted.

See the [error reference](errors.md) for the full envelope and [rate limits](rate-limits.md) for the global limits.

## Reports

### Submit an enhanced report

`POST /reports/enhanced` (`submit_enhanced_report`) validates the payload with `EnhancedReportRequest` before any database work:

- `target_type` must be `message` or `user`, and `target_id` must pass `parse_id`.
- `category` must be one of `harassment`, `spam`, `inappropriate`, `illegal`, `hate_speech`, `threats`, `impersonation`, `other`.
- `priority` must be one of `low`, `medium`, `high`, `critical`.
- `reason`, `details`, and other text fields are bounded and stripped of control characters (`_bounded_text`, `reject_control_characters`). A reported-message preview is bounded to 500 characters (`MAX_MESSAGE_CONTENT_PREVIEW`).
- Submission is capped at 10 reports per 60 seconds per user (`ENHANCED_REPORT_RATE_LIMIT` / `ENHANCED_REPORT_RATE_WINDOW`). Exceeding it returns 429; if the shared rate-limit tier is unavailable the route returns 503 rather than silently allowing unbounded submissions.

Evidence links are checked in `_is_safe_url` (`src/api/routes/features/reports.py`) and run in the threadpool through `_is_safe_url_async`, so DNS resolution never blocks the event loop:

- At most `MAX_EVIDENCE_URLS` = 5 URLs, each at most 2048 characters.
- The scheme must be `http` or `https`; a username or password in the authority is rejected; a literal backslash in the authority is rejected (it is a `urlparse` versus WHATWG-client parser differential).
- The hostname is resolved with `socket.getaddrinfo`, and every resolved address is passed to the shared `reject_forbidden_ip_literal` gate (`src/core/security/outbound.py`). Loopback, link-local, private, multicast, CGNAT, and other non-public ranges are refused. Any unsafe URL rejects the whole report, and the rejected URL is never reflected in the error body.

```bash
curl -sS -X POST "$BASE/reports/enhanced" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
        "target_type":"message",
        "target_id":"123456789012345678",
        "reason":"Spam link in channel",
        "category":"spam",
        "priority":"medium",
        "evidence_urls":["https://example.com/screenshot.png"]
      }'
# 400 when an evidence URL resolves to a private address:
# {"error":{"code":400,"message":"Invalid evidence URL"}}
```

### Update report status

`PATCH /reports/{report_id}/status` requires an admin account with the `reports.action` permission (`check_admin_permission`). `status` must be one of `open`, `investigating`, `resolved`, `dismissed`, `escalated`; `priority` is revalidated on update. The statement is fully parameterized and uses `COALESCE` so omitted fields keep their stored values.

Setting the status to `open` is the only transition that clears lifecycle metadata: `resolution`, `resolved_at`, `resolved_by`, `escalated_at`, `reviewed_at`, and `reviewed_by` are reset to `NULL`. Assignment, priority, and admin notes are deliberately retained. A report id that does not exist returns 404 instead of falsely reporting success after a zero-row `UPDATE`.

```bash
curl -sS -X PATCH "$BASE/reports/123456789012345678/status" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"open"}'
# {"success":true,"report_id":"123456789012345678","status":"open"}
```

### Row projections

Tuple-backed database drivers are mapped to dicts with per-table column tuples: `_REPORT_COLUMNS`, `_MESSAGE_REPORT_COLUMNS`, and `_USER_REPORT_COLUMNS`. Each tuple must match the corresponding table definition in `src/core/reports/schema.py`; a single shared list previously mislabelled every field after `priority` for the message and user report tables. Mapping rows are used as-is. The audit-log route maps tuple rows by their documented positional order and emits snowflake ids as strings.

See the [Reports API](api/reports.md) for the full report surface.

## Voice messages

Both voice routes apply the same metadata limits:

- The content type must be one of `audio/webm`, `audio/ogg`, `audio/mp3`, `audio/mpeg`, `audio/wav`, `audio/x-wav`, `audio/opus`.
- The filename extension must be one of `webm`, `ogg`, `mp3`, `wav`, `opus`.
- Size must be greater than 0 and at most 10 MiB (`MAX_UPLOAD_SIZE`).
- Duration must be greater than 0 and at most 600,000 ms (`MAX_DURATION_MS`, 10 minutes).
- Waveform data, when present, is limited to 8192 characters and rejected if it contains control characters (`_validate_waveform`).

The JSON route stores a client-provided storage URL, so `POST /voice-messages` additionally validates it (`_validate_voice_metadata` and `_validate_voice_storage_url`):

- `javascript:`, `data:`, `file:`, and `blob:` URLs are rejected.
- Local media prefixes `/api/v1/media/`, `/media/`, and `/uploads/` are accepted without DNS checks.
- Otherwise the URL must parse as `http` or `https` with a host, no credentials, and no backslash in the authority. The host is then resolved with `socket.getaddrinfo` in a threadpool and each address is checked against the shared outbound SSRF gate (`reject_forbidden_ip_literal`).

`POST /voice-messages/upload` reads the file through `read_upload_capped` and, when the media module is unavailable, fails closed instead of embedding the audio in a `data:` URL.

```bash
# JSON variant — a local media URL skips DNS screening
curl -sS -X POST "$BASE/voice-messages" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
        "conversation_id":"987654321098765432",
        "filename":"note.ogg",
        "content_type":"audio/ogg",
        "size":4096,
        "duration_ms":3200,
        "url":"/api/v1/media/note.ogg"
      }'

# Multipart variant
curl -sS -X POST "$BASE/voice-messages/upload" \
  -H "Authorization: Bearer $TOKEN" \
  -F 'conversation_id=987654321098765432' \
  -F 'duration_ms=3200' \
  -F 'audio=@note.ogg;type=audio/ogg'
```

See the [Voice API](api/voice.md) for message payloads and playback.

## Onboarding presets

`GET /onboarding/presets` returns the static catalog keys (`community`, `gaming`, `education`, `business`, `open_source`) and their step definitions. `POST /onboarding/apply-preset` checks the preset name, parses `server_id` with `parse_id`, and requires either `onboarding.manage` or `server.manage` permission.

Applying a preset is intentionally a partial-success operation: each step is attempted independently. A step that fails is returned in `steps_created` with an `error` field, and the endpoint still returns `200` with `"success": true`. There is no single `Failed to create onboarding steps` error response, so callers must inspect each step result.

```bash
curl -sS -X POST "$BASE/onboarding/apply-preset" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"server_id":"123456789012345678","preset":"community"}'
```

## Audit logs

`GET /users/@me/audit-logs` accepts an optional `server_id` filter (validated with `parse_id` before any server scan) and an optional `action` filter. The result window is `limit` (1 to 100, default 25).

Access is scoped by `server.view_audit_log`: candidate server ids are collected from `get_servers`, capped at `_MAX_AUDIT_SERVERS` = 200, and resolved with the batched `get_permissions_bulk` resolver where available. Only servers the caller may view are placed into the parameterized `server_id IN (...)` clause; a requested `server_id` that is not in that set returns 403. If no server is viewable, the response is `{"entries":[]}`.

```bash
curl -sS "$BASE/users/@me/audit-logs?server_id=123456789012345678&action=message_edit&limit=25" \
  -H "Authorization: Bearer $TOKEN"
# {"entries":[{"id":"...","server_id":"...","user_id":"...", ...}]}
```

## Authorization and service resolution

Feature routes fail closed when a required backend is unavailable:

- `common.py::resolve_participant_service` resolves the messaging module's real `ParticipantService` from the manager (`_manager._participant_svc`) rather than from a module-level attribute, which was always `None`. Messaging services deny participation checks when the checker is missing, so a wrong lookup would turn every legitimate request into a 403.
- `call_or_raise` converts `ValueError` to 400 and `PermissionError` to 403, logging the underlying detail with `logger.debug` and returning only client-safe messages such as `Invalid request` or `Not a participant in this conversation`.

## Verification

`src/tests/features/test_next_findings_security.py` contains two focused regression tests: one asserts the tuple shape used by the audit-log row projection, and one asserts stable report projection columns. Run them with:

```bash
.venv/bin/python -m pytest src/tests/features/test_next_findings_security.py -q
```

The checks in this guide are grounded in the committed sources named in each section: `src/api/routes/features/*.py`, `src/api/schemas/common.py`, `src/api/middleware/error_handling.py`, `src/core/security/hardening/*`, and `src/core/security/outbound.py`.

## Related documentation

- [Error codes and envelope](errors.md)
- [Rate limits](rate-limits.md)
- [API overview](api/index.md)
- [Reports API](api/reports.md)
- [Voice API](api/voice.md)
- [Authentication API](api/authentication.md)
