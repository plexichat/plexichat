# Media API

Use the Media API to report content hashes for moderation, run resumable (chunked) uploads, download uploaded attachments, proxy external images through the server, and inspect compression capabilities. User avatars and server icons are documented separately on the [Avatars](avatars.md) page.

**Base URL:** `https://api.plexichat.com/api/v1` (for development, `http://localhost:8000/api/v1`). Every path below is relative to that base URL.

The behavior documented here is grounded in the committed implementation: `src/api/routes/media.py`, `src/api/media_serving.py`, `src/api/schemas/media.py`, and the `src/core/media/` package. Configuration defaults come from `src/config_defaults.py`; operators can override them in `config.yaml` (see [Media configuration](../deployment/configuration/config-media.md)).

## Authentication and permissions

Every `/media` route resolves the caller with the `get_current_user` dependency. Send an `Authorization: Bearer <token>` header on each request. See [Authentication](authentication.md) for token types and acquisition.

There is no media-specific OAuth scope. OAuth clients request scopes from the catalog in [OAuth scopes](../oauth-scopes.md); `identify` covers a user's username, avatar, and banner. Attachment downloads are the exception: they also accept a signed URL, the session cookie (for `<img>` tags), or an internal service request, as described in [Download an attachment](#download-an-attachment).

Server icon writes require the `server.manage` permission (or server ownership); see [Permissions](../end-user/permissions.md) and the [Avatars](avatars.md) page.

Standard error codes:

| Code | Condition |
|------|-----------|
| `400` | Invalid parameter, MIME type, size, or URL |
| `401` | Missing, invalid, or expired token |
| `403` | Access denied or file blocked by the security scan |
| `404` | File, session, or proxy module not found |
| `413` | Storage quota exceeded on upload |
| `429` | Rate limit exceeded |
| `500` | Internal server error |

Error bodies follow the envelope in [Error responses](../errors.md): `{"error": {"code": <code>, "message": "<text>"}}`.

## Limits at a glance

### File size limits

Per-category limits are configured under `media.size_limits`. Defaults (from `src/config_defaults.py`):

| Category | Bytes | Human readable |
|----------|-------|----------------|
| `image` | `10485760` | 10 MiB |
| `video` | `104857600` | 100 MiB |
| `audio` | `52428800` | 50 MiB |
| `document` | `26214400` | 25 MiB |
| `icon` | `2097152` | 2 MiB |
| `avatar` | `5242880` | 5 MiB |
| `other` | `10485760` | 10 MiB |

- Creating an upload session accepts `total_size` strictly greater than `0` and at most `1073741824` bytes (1 GiB), but the *effective* cap for a given upload is its category limit above. On non-free tiers a license `max_file_size_mb` can lower that cap further.
- Category detection uses the declared MIME type; document-like types (`.pdf`, `.zip`, Office formats, `text/plain`, `text/csv`, `application/json`, and others) are bucketed as `document` rather than the narrower `other` limit.
- Uploads are validated against magic bytes as well as the declared MIME type; a mismatch is rejected.

### Allowed MIME types

Defaults are configured under `media.allowed_types` (category keys are singular):

| Category | Allowed types |
|----------|---------------|
| `image` | `image/jpeg`, `image/png`, `image/gif`, `image/webp` |
| `video` | `video/mp4`, `video/webm`, `video/quicktime` |
| `audio` | `audio/mpeg`, `audio/ogg`, `audio/wav`, `audio/webm` |
| `document` | `application/pdf`, `text/plain`, `application/zip`, `text/markdown`, `application/json` |
| `other` | `application/octet-stream`, `application/x-plexisum` (an explicit, fail-closed allow-list) |

`text/html`, XHTML, and JavaScript/ecmascript content types are always rejected regardless of configuration. SVG is not in the default allow-list; it must pass the upload pipeline's XML sanitizer. `application/octet-stream` remains accepted as the inert fallback clients use for unknown types. See [Media configuration](../deployment/configuration/config-media.md) for tuning.

### Rate limits

Plexichat applies the general global, per-user, per-IP, and route limits described in [Rate limits](../rate-limits.md). Media adds two of its own:

| Scope | Default | Config key |
|-------|---------|------------|
| Uploads | 10 per minute, 100 per hour, 512 MiB total per day | `media.rate_limit` (`enabled: true`) |
| External image proxy | 120 requests per 60 seconds per user | `media.proxy_rate_limit` (`requests_per_window`, `window_seconds`) |
| Thumbnail generation | 60 requests per minute per user | `media.image_processing.max_thumbnail_requests_per_minute` |

Exceeding the proxy limit returns `429 Too Many Requests` with the message `Too many proxied media requests; retry later`. See [Rate-limit configuration](../deployment/configuration/config-rate-limiting.md).

## Report a content hash

### `POST /media/report`

Report a file hash for moderation review. Multiple reports on the same hash can trigger automatic blocking (the deduplication module defaults to an auto-block threshold of 5 reports). Both SHA-256 and perceptual hashes are supported.

**Request body**

| Field | Type | Required | Constraints |
|-------|------|----------|-------------|
| `hash_value` | string | yes | SHA-256 or perceptual hash, 16–128 characters |
| `reason` | string | yes | 1–500 characters |
| `details` | string | no | Up to 2000 characters |
| `phash_value` | string | no | Perceptual hash for images, up to 64 characters |
| `uploader_id` | Snowflake ID string | no | User ID of the uploader |
| `message_id` | Snowflake ID string | no | Message containing the attachment |
| `attachment_url` | string | no | Up to 2000 characters; passes the outbound SSRF gate |
| `block_uploader` | boolean | no | Request that the uploader be blocked; default `false` |

**Response `200 OK`**

```json
{
  "success": true,
  "report_id": "123456789012345678",
  "message": "Report submitted successfully"
}
```

```bash
curl -X POST "http://localhost:8000/api/v1/media/report" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"hash_value":"0123456789abcdef0123456789abcdef","reason":"harmful content","block_uploader":false}'
```

**Errors:** `401` invalid or expired token; `500` internal server error.

### `GET /media/hash/{hash_value}/status`

Check whether a hash is blocked.

**Response `200 OK`**

| Field | Type | Description |
|-------|------|-------------|
| `hash_value` | string | The hash that was checked |
| `is_blocked` | boolean | Whether the hash is blocked |
| `reason` | string or null | Block reason when `is_blocked` is true |

```bash
curl "http://localhost:8000/api/v1/media/hash/0123456789abcdef0123456789abcdef/status" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

## Resumable (chunked) uploads

Use this flow for large or unreliable uploads. Treat every `session_id` as opaque. A background maintenance sweep removes expired sessions and their temporary files (checks run at least every 30 seconds; `media.chunked_upload.cleanup_interval` defaults to 300 seconds).

### `POST /media/upload/session`

Create an upload session.

**Request body**

| Field | Type | Required | Constraints |
|-------|------|----------|-------------|
| `filename` | string | yes | Original filename, 1–255 characters |
| `content_type` | string | yes | MIME type, 1–100 characters |
| `total_size` | integer | yes | `> 0` and `<= 1073741824` (1 GiB); also subject to the category limit |

**Response `200 OK`**

| Field | Type | Description |
|-------|------|-------------|
| `session_id` | string | Opaque session ID |
| `chunk_size` | integer | Expected chunk size in bytes (default 5 MiB, configurable) |
| `total_chunks` | integer | Number of chunks expected |
| `expires_at` | integer | Expiration as a Unix timestamp in milliseconds (default lifetime 1 hour) |

```bash
curl -X POST "http://localhost:8000/api/v1/media/upload/session" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"filename":"clip.mp4","content_type":"video/mp4","total_size":10485760}'
```

**Errors:** `400` invalid request or file too large; `401`; `500`. Configuration bounds: chunk size 1 KiB–64 MiB, at most 200 chunks.

### `POST /media/upload/chunk/{session_id}`

Upload one chunk. Send the chunk bytes as the `file` part of `multipart/form-data`.

| Parameter | Location | Required | Description |
|-----------|----------|----------|-------------|
| `session_id` | path | yes | Session ID |
| `chunk_index` | query | yes | Zero-based chunk index |
| `chunk_checksum` | query | no | Lowercase-hex SHA-256 checksum for verification |
| `file` | form field | yes | Chunk bytes |

**Response `200 OK`**

| Field | Type | Description |
|-------|------|-------------|
| `success` | boolean | Whether the chunk was stored |
| `chunk_index` | integer | Index of the uploaded chunk |
| `uploaded_chunks` | integer | Chunks stored so far |
| `total_chunks` | integer | Total chunks in the session |
| `progress_percent` | number | Overall progress percentage |
| `is_complete` | boolean | Whether all chunks have arrived |
| `error` | string or null | Error detail when `success` is false |

```bash
curl -X POST "http://localhost:8000/api/v1/media/upload/chunk/SESSION_ID?chunk_index=0" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@chunk-000.bin"
```

A failed chunk can be retried by index without restarting the session. **Errors:** `400` invalid chunk or session; `401`; `500`.

### `POST /media/upload/complete/{session_id}`

Assemble the chunks, record the file, and start asynchronous processing (including the malware scan). The session is cleaned up after completion.

**Response `200 OK`**

```json
{"success": true, "size": 10485760, "message": "Upload complete. File ready for processing."}
```

```bash
curl -X POST "http://localhost:8000/api/v1/media/upload/complete/SESSION_ID" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**Errors:** `400` session not complete or not found; `401`; `500`.

### `GET /media/upload/sessions`

List the authenticated user's active sessions. Each `UploadSessionInfo` has `session_id`, `filename`, `content_type`, `total_size`, `uploaded_chunks`, `total_chunks`, `progress_percent`, `status`, and `expires_at`. Status values are `pending`, `uploading`, `complete`, and `error`.

```bash
curl "http://localhost:8000/api/v1/media/upload/sessions" -H "Authorization: Bearer YOUR_TOKEN"
```

### `DELETE /media/upload/session/{session_id}`

Cancel a session and remove its stored chunks. Returns `{"success": true}`; an unknown session returns `404`.

```bash
curl -X DELETE "http://localhost:8000/api/v1/media/upload/session/SESSION_ID" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

## Download an attachment

### `GET /api/v1/media/attachments/{filename}`

Serve an uploaded attachment. Files are always streamed through the server, so local, S3, and database backends all behave the same way and access control is enforced consistently. The `filename` must be a single path segment: values containing `..`, `/`, or `\` are rejected with `400`.

**Authentication** — access is granted when any of these applies:

1. A valid `Authorization: Bearer <token>` header.
2. A valid session cookie -- `__Host-plexichat_token`, or the legacy `plexichat_token` when `Secure` is disabled (used by `<img>` and other browser tags).
3. A valid signed URL (`fid`, `exp`, and `sig`, optionally `uid`). A `uid`-bound URL is still subject to the per-file access check unless the caller is an admin or internal service; intentionally public assets carry no `uid`.
4. An internal service request.

If none apply, the server returns `401`. After authentication, non-admin, non-internal callers must pass `check_file_access(filename, user_id)`; otherwise `403`.

**Malware-scan gate** — a file is served only when its `scan_status` is `clean`, or `skipped` (the correct state when scanning is disabled by policy, which is the default: `media.scanner_enabled: false`). Every other state is blocked:

| `scan_status` | Result |
|---------------|--------|
| `clean` | Served (`200` or `206`) |
| `skipped` | Served (`200` or `206`) |
| `pending` | `403 File not available` |
| `infected` | `403 File blocked by security scan` |
| `error` or any other value | `403 File blocked by security scan` |
| deleted or missing | `404 File not found` (metadata cache entry is dropped) |

When a scan reports `infected`, the file is soft-deleted, referencing message attachments are removed, and a `MESSAGE_UPDATE` gateway event is broadcast to channel members.

**Range and conditional requests**

- A single `Range: bytes=start-end` request is supported on seekable streams, including suffix ranges (`bytes=-N` for the final N bytes) and open-ended ranges (`bytes=start-`). It returns `206 Partial Content` with `Content-Range: bytes start-end/size`. Multi-range and malformed headers are ignored and fall back to the full `200` response.
- A well-formed range that selects no byte (start at or past EOF, an inverted range, or a zero-length suffix) returns `416 Range Not Satisfiable` with `Content-Range: bytes */size` and an empty body.
- `If-Range` gates the Range: a matching strong `ETag` serves the range; a stale or weak validator, or an HTTP-date (the route emits no `Last-Modified`), discards it and returns the full `200` representation.
- `If-None-Match` is compared against `ETag: "<file_id>-<size>"` and returns `304 Not Modified` on a match; it is evaluated before `Range`/`If-Range`, so a matching validator always wins.
- Responses are `Cache-Control: no-store` with `Accept-Ranges: bytes`, `ETag`, and `Vary: Authorization, Cookie, Origin, Range`, plus CORS headers when the origin is allowed.

**Content type and disposition** — the stored content type is used. `image/*`, `video/*`, and `audio/*` are served `inline` except `image/svg*`, which is forced to a download; all other types use `Content-Disposition: attachment; filename="..."`. Append `?download=1` to force an attachment for any type. Filenames are normalized to ASCII and sanitized before being placed in the header.

```bash
curl "http://localhost:8000/api/v1/media/attachments/9f3a1c7b5e2d4a80.jpg" \
  -H "Authorization: Bearer YOUR_TOKEN"

# Range request with a cookie-authenticated browser client
curl -H "Cookie: __Host-plexichat_token=YOUR_SESSION_COOKIE" \
     -H "Range: bytes=0-1023" \
     "http://localhost:8000/api/v1/media/attachments/9f3a1c7b5e2d4a80.jpg"
```

**Errors:** `400` invalid filename; `401` authentication required or invalid token; `403` access denied or file not available; `404` not found or deleted; `500` retrieval failed.

## Signed URLs

Signed URLs are generated server-side through `MediaManager.sign_url()` and returned by API responses that embed media; there is no standalone HTTP signing endpoint. The HMAC-SHA256 signature binds the path, file ID, expiry, and — when present — a user ID.

| Query parameter | Meaning |
|-----------------|---------|
| `fid` | Media file ID |
| `exp` | Expiry as a Unix timestamp in **milliseconds** |
| `sig` | URL-safe Base64 HMAC-SHA256 signature (no padding) |
| `uid` | Optional user ID the URL is bound to |

- The default lifetime is `media.signing_expiry` (3600 seconds / 1 hour); callers can request a different lifetime when the URL is generated.
- When `uid` is present, verification requires a matching authenticated user, and the attachment route additionally rechecks per-file access so revoking channel access invalidates an unexpired URL.
- If `media.signing_key` is unset or uses a known insecure default, the server generates an ephemeral per-process key; signed URLs then stop working after a restart. Configure a stable secret key in production.
- For S3 files the signer may return a native presigned URL; otherwise it signs the `/api/v1/media/attachments/{filename}` proxy path. Encrypted files are always signed through that proxy path.

A signed URL can be opened directly (no `Authorization` header needed for a public, `uid`-less URL):

```bash
curl "http://localhost:8000/api/v1/media/attachments/9f3a1c7b5e2d4a80.jpg?fid=123&exp=1764288000000&sig=SIGNATURE"
```

## Compression status

### `GET /media/compression/status`

Report the server's compression capabilities.

**Response `200 OK`**

| Field | Type | Description |
|-------|------|-------------|
| `enabled` | boolean | Whether compression is enabled globally |
| `image_compression` | boolean | Whether image compression is enabled |
| `video_compression` | boolean | Whether video compression is enabled |
| `pillow_available` | boolean | Whether Pillow is installed |
| `ffmpeg_available` | boolean | Whether ffmpeg is installed |
| `ffprobe_available` | boolean | Whether ffprobe is installed |

```bash
curl "http://localhost:8000/api/v1/media/compression/status" -H "Authorization: Bearer YOUR_TOKEN"
```

## Proxy external content

### `GET /media/proxy`

Fetch and serve an external image through the server so the origin never learns the client's address. The URL is fetched server-side with SSRF and DNS-rebinding protection, an image allow-list, and rejection of SVG and magic-byte mismatches. Results are cached (`media.proxy_cache_ttl` defaults to 86400 seconds; fetched bodies are capped by `media.proxy_max_size`, 10 MiB by default).

| Query parameter | Required | Description |
|-----------------|----------|-------------|
| `url` | yes | External URL to fetch; must use `http` or `https`, up to 2048 characters |

Only `image/jpeg`, `image/png`, `image/gif`, and `image/webp` are returned; other content types are rejected. Responses carry `X-Content-Type-Options: nosniff`. The per-user rate limit defaults to 120 requests per 60 seconds.

**Response `200 OK`** — raw image bytes with the appropriate `Content-Type`.

| Code | Condition |
|------|-----------|
| `400` | Invalid, blocked, or non-image URL; fetch failure or content-type rejection |
| `401` | Invalid or expired token |
| `404` | Proxy module not available |
| `429` | Per-user proxy limit exceeded |
| `500` | Internal server error |

```bash
curl "http://localhost:8000/api/v1/media/proxy?url=https%3A%2F%2Fexample.com%2Fimage.jpg" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

## Avatars and icons

User avatars and server icons use a separate pipeline: images are validated, resized (default maximum dimension 512 px), stored as BLOBs in the database, and served publicly with `ETag` and `Cache-Control` headers.

| Endpoint | Authentication |
|----------|----------------|
| `GET /api/v1/avatars/users/{user_id}` | Public |
| `POST` / `DELETE /api/v1/avatars/users/@me` | Required |
| `GET /api/v1/avatars/servers/{server_id}` | Public |
| `POST` / `DELETE /api/v1/avatars/servers/{server_id}` | Owner or `server.manage` |

There is also a legacy `POST /api/v1/users/@me/avatar` and a `POST /api/v1/servers/{server_id}/icon` route, both of which delegate to the avatars module. Upload and deletion emit `USER_UPDATE` / `GUILD_UPDATE` gateway events. Allowed image types are `image/jpeg`, `image/png`, `image/gif` (animated GIFs preserved), and `image/webp`. Full request/response schemas, caching headers, and database tables are on the [Avatars](avatars.md) page.

## Attachment uploads and thumbnails

`POST /api/v1/channels/{id}/attachments` stores the file and its database metadata, then returns immediately; thumbnail generation happens asynchronously, so clients should poll message or attachment responses for thumbnail availability. Invalid MIME types, oversized files, malware, and quota failures are reported by that route (`400`, or `413` for quota). The standard thumbnail sizes are 64, 128, 256, and 512 pixels; images smaller than the smallest thumbnail skip generation. See [Channels](channels.md) for the endpoint's request format.

## Client guidance

- Use the session flow for large or unreliable uploads, and retry individual chunks by index rather than restarting.
- Track chunk indexes and checksums on the client so resumed uploads stay consistent, and call complete only when `is_complete` is true.
- Treat `session_id` values as opaque and expect sessions to expire (default 1 hour).
- Expect a newly uploaded attachment to be undownloadable until its scan reaches `clean` (or `skipped` when scanning is disabled).
- Send `If-None-Match` and range headers when downloading, and honor `429` with exponential backoff.
- URL-encode the `url` parameter on the proxy route.

## Related pages

- [Avatars](avatars.md)
- [Authentication](authentication.md)
- [OAuth scopes](../oauth-scopes.md)
- [Rate limits](../rate-limits.md)
- [Error responses](../errors.md)
- [Permissions](../end-user/permissions.md)
- [Media configuration](../deployment/configuration/config-media.md)
- [Rate-limit configuration](../deployment/configuration/config-rate-limiting.md)
- [API index](index.md)
