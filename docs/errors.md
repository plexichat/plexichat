# Error handling

The API reports failures with an HTTP status code and a JSON body. Most endpoints use one standard envelope; a few endpoints and the rate limiter use documented variants described below.

Error responses are produced by the ASGI wrapper `ErrorHandlingMiddleware` and the handlers registered by `setup_exception_handlers` in [the error-handling middleware](../src/api/middleware/error_handling.py). The standard shape is built by `format_error_response` in that module and modelled by `ErrorDetail` / `ErrorResponse` in [the common response schemas](../src/api/schemas/common.py).

## Standard error envelope

```json
{
  "error": {
    "code": 404,
    "message": "Resource not found"
  }
}
```

| Field | Type | Description |
| --- | --- | --- |
| `error.code` | integer | HTTP status code of the response. |
| `error.message` | string | Client-safe, human-readable message. |

Route helpers such as `raise_bad_request`, `raise_forbidden`, `raise_not_found` and `raise_internal` in [the feature route helpers](../src/api/routes/features/common.py) build this envelope directly. Mapped exceptions are converted to it with a stable, per-type message drawn from `ERROR_MAPPINGS` and `GENERIC_ERROR_MESSAGES`; the original exception text is written to the server log instead of being echoed to the client.

Messages pass through `_sanitize_error_message` / `_safe_error_message`: when debug detail is off, responses of 500 or higher report `Internal server error`, and any message containing SQL-like keywords is replaced with `Invalid request`. SQL fragments, filesystem paths, credentials and internal configuration values are not returned in `error.message`.

### Envelope variants

Not every error body has exactly two fields:

- Version errors use a **string** `code` (`VERSION_OUTDATED` or `INVALID_VERSION_FORMAT`) plus extra update fields (see "Version errors" below).
- Security rejections (`SecurityRejection`) return HTTP 400 with an integer `code`, a stable string `reason`, a `message`, and an optional `field`; see [the security error types](../src/core/security/errors.py). `str(exc)` is logged, never returned.
- Rate-limit responses from the limiter use a flat body with `message`, `retry_after`, `global` and optional `scope`, not the standard envelope (see "Rate-limit errors (429)" below).

## Validation errors are 400, never 422

FastAPI normally emits 422 for Pydantic validation failures. Plexichat normalizes every `RequestValidationError` to **400** in both the ASGI middleware and the registered `validation_exception_handler`, returning:

```json
{
  "error": {
    "code": 400,
    "message": "Request validation failed"
  }
}
```

Field names, submitted values and validator details are **not** included in the response body. They are written only to the server log, where `_redact_validation_error_inputs` masks the rejected `input` and `ctx` values so passwords, reset tokens and 2FA codes are not persisted. Do not expect a field-specific message such as `Invalid <field>: <reason>`; validate on the client using your own request schema. This matches the `ValidationError -> 400` entry in `ERROR_MAPPINGS`.

## HTTP status codes

| Code | Meaning | Typical cause |
| --- | --- | --- |
| 400 | Bad request | Pydantic validation failure, malformed ID, invalid or oversized input, bad version format. |
| 401 | Unauthorized | Missing, invalid or expired token, or invalid credentials. |
| 403 | Forbidden | Permission denied, blocked or banned user, locked/disabled account, unavailable licensed feature. |
| 404 | Not found | Resource, member, invite or webhook does not exist or is unusable. |
| 409 | Conflict | Resource or membership already exists. |
| 410 | Gone | Archived resource or exhausted invite. |
| 413 | Payload too large | Upload exceeds a configured size limit. |
| 423 | Locked | Resource is locked (`LockedError`). |
| 426 | Upgrade required | Client version is below the minimum supported version. |
| 429 | Too many requests | Rate limited; back off using `Retry-After` / `retry_after`. |
| 500 | Internal server error | Unhandled exception; message is generic unless internal debug detail is enabled. |
| 503 | Service unavailable | A required backend (for example the database) is unavailable. |
| 507 | Insufficient storage | Channel is full (`ChannelFullError`). |

These statuses come from the mapping tables in the middleware, from the typed mapping in [the exception mapping module](../src/api/routes/exception_mapping.py), and from route-level `HTTPException`s.

## Error messages by category

The middleware substitutes stable generic messages for mapped exception types; route helpers may pass an explicit message. Treat the text as display-only and branch on the HTTP status code and `error.code`.

### Authentication (401)

- `Authentication required` — no credentials supplied (status fallback and several auth routes).
- `Invalid credentials` — failed login (`InvalidCredentialsError`).
- `Invalid authentication token` / `Invalid token` — malformed or invalid token (`TokenInvalidError`, token-authenticated routes).
- `Authentication token has expired` — expired token (`TokenExpiredError`).
- `Invalid code` — wrong 2FA code on the two-factor confirmation routes.

### Authorization and access (403)

- `Access denied`, `Permission denied` — the caller lacks permission (`AccessDeniedError`, `PermissionDeniedError`).
- `Account is locked`, `Account is disabled` — login refused by account state.
- `Feature not available` — required licensed feature is missing (`LicenseFeatureError`).
- `Action is blocked` — blocked user (`BlockedError`).
- `Cannot message this user` — conversation access denied when creating a DM.

### Validation and bad input (400)

- `Request validation failed` — Pydantic validation failure, with no field detail in the body.
- `Invalid request`, `Validation failed`, `Invalid channel type` — mapped `InvalidError`, `ValidationError` and `ChannelTypeError` families.
- `Invalid storage URL` — a voice metadata URL failed private-network or credential checks in [the voice feature route](../src/api/routes/features/voice.py).

### Not found (404)

- `Resource not found` — mapped `NotFoundError` family.
- `User is not in the channel` — `UserNotInChannelError`.
- `Invalid recipient` — an invalid DM recipient (`InvalidRecipientError`).

### Conflict (409)

- `Resource already exists`, `User already exists` — duplicate resource or identity (`AlreadyExistsError`, `UserExistsError`).
- `Already a member of this server` — duplicate membership in the invite join flow.

### Gone, locked and full (410 / 423 / 507)

- `Resource is archived` (410) — `ArchivedError`.
- `Invite is no longer usable` (410) — an invite that exhausted its maximum uses.
- `Resource is locked` (423) — `LockedError`.
- `Channel is full` (507) — `ChannelFullError`.

### Server errors (500 / 503)

- `Internal server error` (500) — unmapped exception with debug detail disabled.
- `Database not available` (503) — a route requiring a backend that is unavailable.

The version-negotiation endpoint (`POST /version/negotiate`) in [the version route](../src/api/routes/version.py) uses string error codes and echoes sanitized version information:

```json
{
  "error": {
    "code": "VERSION_OUTDATED",
    "message": "Client version 0.9.0a1 is no longer supported. Please update to at least 1.0.0a1.",
    "client_version": "0.9.0a1",
    "min_version": "1.0.0a1",
    "server_version": "1.0.0a1",
    "update_url": null
  }
}
```

| Code | HTTP status | Meaning |
| --- | --- | --- |
| `VERSION_OUTDATED` | 426 | Client is below the minimum supported version; an update is required. |
| `INVALID_VERSION_FORMAT` | 400 | Version string could not be parsed, or exceeded the 128-character limit. `client_version` may be echoed after control characters are stripped. |

`update_url` is deployment-configured and may be `null`.

## Rate-limit errors (429)

The rate limiter (see [the middleware](../src/core/ratelimit/middleware.py) and [the response models](../src/core/ratelimit/models.py)) returns HTTP 429 with a **flat** body:

```json
{
  "message": "You are being rate limited.",
  "retry_after": 4.567,
  "global": false,
  "scope": "channel"
}
```

`retry_after` is the number of seconds until the next allowed request; `global` indicates a global limit and `scope` names the limited bucket. The response also carries a `Retry-After` header (an integer number of seconds) and `X-RateLimit-*` headers. Webhook and search throttling instead return the standard envelope with a `Retry-After` header (see [the exception mapping module](../src/api/routes/exception_mapping.py)); in that case the body has no `retry_after` field. Prefer the `Retry-After` header when it is present.

## Debug and self-test detail

A raw 5xx message is exposed only when `api.debug` is enabled **and** the request is a valid internal/self-test request: a localhost peer plus the constant-time-checked `X-Plexichat-Internal-Secret` header. Enabling `api.debug` alone never unlocks internal messages. A stack trace is added to `error.traceback` only when `selftest.capture_stack_traces` is enabled, the request is a self-test request, and the `X-Plexichat-SelfTest-Debug: true` header is present. See [the exception handlers](../src/api/middleware/error_handling.py).

## How to handle errors

1. Read the HTTP status code first.
2. Parse the body: normally `error.code` and `error.message`; for a 429 from the limiter use the flat `retry_after` or the `Retry-After` header; for version errors read the string `error.code` and the update fields.
3. For 400, prompt the user to correct their input using your own schema — the body carries no field detail.
4. For 401, refresh or re-authenticate. For 403, explain the missing permission rather than retrying unchanged.
5. For 429, wait the indicated seconds before retrying and apply backoff.
6. For 426, prompt the user to update, using `min_version` and `update_url`.
7. For 5xx, show a generic failure message and log the status; do not display raw detail.

### Python example

```python
import time
import requests

def api_request(method, url, **kwargs):
    response = requests.request(method, url, **kwargs)
    if response.ok:
        return response.json()

    status = response.status_code
    body = response.json()
    error = body.get("error", {})

    if status == 429:
        wait = float(response.headers.get("Retry-After") or body.get("retry_after") or 1)
        time.sleep(wait)
        return api_request(method, url, **kwargs)

    if status == 401:
        refresh_token()
        return api_request(method, url, **kwargs)

    if status == 426:
        show_update_prompt(error.get("min_version"), error.get("update_url"))
        raise APIError(error.get("message", "Update required"))

    # 400/403/404/409/410/5xx: display the client-safe message.
    raise APIError(error.get("message") or body.get("message") or "Request failed")
```

### JavaScript example

```javascript
async function apiRequest(url, options) {
  const response = await fetch(url, options);
  if (response.ok) return response.json();

  const status = response.status;
  const body = await response.json();
  const error = body.error || {};

  if (status === 429) {
    const header = response.headers.get('Retry-After');
    const wait = header ? Number(header) : (body.retry_after ?? 1);
    await sleep(wait * 1000);
    return apiRequest(url, options);
  }
  if (status === 401) {
    await refreshToken();
    return apiRequest(url, options);
  }
  if (status === 426) {
    showUpdatePrompt(error.min_version, error.update_url);
  }
  throw new Error(error.message || body.message || 'Request failed');
}
```

## Related documentation

- [Error-handling middleware](../src/api/middleware/error_handling.py) — `format_error_response`, `setup_exception_handlers`, status and message mapping tables.
- [Common response schemas](../src/api/schemas/common.py) — `ErrorDetail` and `ErrorResponse`.
- [Version negotiation route](../src/api/routes/version.py) — version error codes and fields.
- [Exception mapping](../src/api/routes/exception_mapping.py) — typed exception to HTTP status mapping and `Retry-After`.
- [Rate-limit middleware](../src/core/ratelimit/middleware.py) and [response models](../src/core/ratelimit/models.py) — the 429 body shape.
- [Authentication API](api/authentication.md) and [rate limits](rate-limits.md).
