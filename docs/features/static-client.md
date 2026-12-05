# Static client serving

Plexichat can download, verify, and serve the official web client (`plexichat-client` Vite build) from the FastAPI backend itself. With `static_client.enabled: true`, the `src/static_client` package fetches a release from the GitLab Releases API, installs it locally, and an ASGI middleware serves it for browser routes. You can run one process and one origin instead of deploying a separate static web server.

This page describes the runtime behavior implemented in `src/static_client` and `src/config_defaults.py`. For the complete key reference, see [Static client configuration](../deployment/configuration/config-static-client.md).

## Components

| Module | Responsibility |
| --- | --- |
| `config.py` | Typed `StaticClientConfig`; reads the `static_client` section of the central config store. |
| `fetcher.py` | GitLab Releases API client, checksum verification, safe download and extraction. |
| `manager.py` | Chooses the active version, installs it, writes the manifest and `config.js`, prunes old versions. |
| `manifest.py` | Signed file-hash manifest, startup verification, key-epoch handling. |
| `router.py` | `StaticClientMiddleware`: file serving, SPA fallback, headers, rate limits. |
| `service.py` | Startup install and the background auto-update task. |

The FastAPI lifespan calls `run_static_client_initial_install()` and `start_static_client_service()` at startup and `stop_static_client_service()` at shutdown (`src/api/app.py`). The middleware is registered with `app.add_middleware(StaticClientMiddleware, ...)` by `install_static_client_middleware(app)`; that function returns `None` when the feature is disabled or `serve` is false.

## When to use it

* **One deployment surface.** One process, one domain, one CORS configuration.
* **Release-based updates.** New client tags are picked up by the update check; `auto_update_min_age_seconds` controls how long a release must exist before it is installed.
* **Integrity checks.** Every download is verified against a `dist.zip.sha256` sidecar, and every installed file is hashed into a signed manifest that is checked on startup.
* **SPA-friendly serving.** Hashed assets get long-lived cache headers; HTML is `no-store`; unknown browser paths fall back to `index.html`.

## Minimal setup

```yaml
static_client:
  enabled: true
  git_lab:
    project_id: 2
```

```bash
export PLEXICHAT_GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"
```

`GitLabConfig.resolved_token()` reads the environment variable named by `git_lab.private_token_env` (default `PLEXICHAT_GITLAB_TOKEN`) and sends it as the `PRIVATE-TOKEN` header. `project_id` must be greater than zero; otherwise no releases are considered. Restart the server after changing the configuration.

## How a version is chosen

1. The manager reads the running server version with `utils.version.current()`.
2. `GitLabReleaseClient.list_release_assets_for_version(major, minor, patch)` lists releases for the configured project, paging up to 20 pages of 100 entries. It keeps tags matching `^<major>\.<minor>\.<patch>(?:[abrc]\d+)?$`, finds the `dist.zip` and `dist.zip.sha256` asset links, and sorts matches newest first (release tuple, then pre/post/dev components).
3. `ensure_active()` walks that list from newest to oldest. It ignores versions older than the active one; when a candidate equals the active version it verifies the on-disk manifest before declaring the install current.
4. With `auto_update` enabled, a release whose published timestamp is younger than `auto_update_min_age_seconds` (default `3600`) is skipped and the next older candidate is tried. If every newer release fails that check, the result carries `error="below_min_age"` and the current install is kept. With `auto_update` disabled, the age check is not applied.

> `version_pin` is present in configuration (`match_server` in `src/config_defaults.py`, `latest` in the typed loader in `src/static_client/config.py`), but the selection path in `manager.py` does not read it. Candidate releases are matched against the server's major/minor/patch triple. Set the key explicitly if your tooling expects a stable value, but do not rely on it to change which release is installed.

## Download and verification pipeline

`download_and_verify_release()` and `install_zip_at()` implement the following gates, in order:

1. Files are written to a temporary directory prefixed `plexichat-client-` and removed if any step fails.
2. The checksum asset (capped at 4096 bytes) is downloaded; its first token must be exactly 64 hexadecimal characters. A malformed checksum is rejected instead of silently disabling verification.
3. If a release has no checksum asset and `git_lab.require_sha256` is true (the default), the install is refused. Legacy release pipelines can opt out with `git_lab.require_sha256: false`, which logs a warning that the install is proceeding without integrity verification.
4. The zip is streamed with a hard cap of `max_zip_size_bytes` (default `104857600`, i.e. 100 MiB) and its SHA-256 is compared with the expected digest.
5. Redirects are followed manually, at most five hops deep. Each target is rechecked by the shared outbound SSRF gate, and credential headers (`authorization`, `proxy-authorization`, `private-token`, `cookie`) are dropped when the origin changes.
6. Before extraction, archive metadata is preflighted: absolute paths, drive letters, `..` traversal, and symlinks are rejected; the archive is limited to 20,000 entries; each member and the cumulative uncompressed total must fit `max_zip_size_bytes × 20`; and expansions over 256:1 are refused once declared output exceeds 8 MiB. A per-chunk budget guards against archives that lie about member sizes. Anything that fails removes the files created during extraction.

On success the manager generates a signed manifest, writes runtime `config.js`, atomically replaces the `current_version` marker, and prunes old installs.

## On-disk layout

```text
~/.plexichat/client/
├── current_version          # single line: active version tag
├── 1.0.0a243/               # unpacked dist for that version
│   ├── index.html
│   ├── config.js            # generated by the backend
│   ├── manifest.json
│   ├── manifest.json.hmac
│   ├── manifest.json.epoch
│   └── assets/
├── .quarantine/             # untrusted installs moved aside
└── ...
```

`StaticClientConfig.install_path()` expands `~` and falls back to `~/.plexichat/client` when the configured path is not absolute. `prune_old_versions()` retains the active version plus up to four of the newest remaining installs (five total) and deletes the rest. The `current_version` marker is treated as untrusted input: `current_install_path()` validates it with `parse_version()`, rejects separators and parent references, and confines the resolved path to the install directory before the middleware uses it as its root.

## Manifest integrity and tamper response

`manifest.json` stores SHA-256 hashes of installed files, excluding `config.js` and the manifest files themselves. It is signed with HMAC-SHA256 using a key HKDF-derived from the server KEK; if the KEK is unavailable, `get_signing_key()` returns `None` and manifest verification is skipped.

On startup, when the active version matches a candidate release, `verify_manifest_detailed()` checks the HMAC, compares the signed file set with the files actually on disk, and rehashes every listed file. A missing file, a hash or file-set mismatch, or a parse error means the install is untrusted: it is moved to `<install_dir>/.quarantine/<tag>.untrusted-<epoch>-<status>` (deleted if the move fails) and downloaded again. Tampered bytes are never re-signed.

An HMAC mismatch is re-signed only for a proven key rotation: the stored key epoch must differ from the current one **and** every file must still match the signed hashes and file set. Otherwise the install is quarantined and re-downloaded. `config.js` is excluded from verification because it is written after the manifest is signed; the router passes the configured filename as an extra exclusion.

## Runtime `config.js`

After installation, the `config_injection.content` template is rendered into `<dist>/config.js`. The `{origin}` and `{version}` placeholders are substituted with JSON-escaped values so a hostile `Host` header cannot break out of the JavaScript string literal. The on-disk copy uses `public_server_url` when set and otherwise falls back to `http://localhost:<server.port>`.

For requests to the configured filename (default `config.js`), the middleware generates the file per request instead of reading it from disk. The origin is chosen in this order: configured `public_server_url`, the request `Origin` header, the request `Host` plus scheme, then the manager fallback. The response uses `Cache-Control: no-store, max-age=0` and the standard static security headers. Set `static_client.config_injection.enabled: false` to ship your own file. In Docker, `PLEXICHAT_PUBLIC_SERVER_URL` takes precedence over the YAML value (`src/static_client/config.py`).

## Serving behavior

`StaticClientMiddleware` handles HTTP `GET` and `HEAD` requests only. It first excludes the API prefix from `api.api_prefix` plus `/api/`, `/admin`, `/docs`, `/openapi.json`, `/redoc`, `/gateway`, `/health`, `/status`, `/static`, and `/public`, then claims static prefixes (`/assets/`, `/css/`, `/js/`, `/config.js`, `/robots.txt`, and others), hashed-extension files, HTML files, and — as a fallback — every other path. Unclaimed requests pass through to the application.

* **SPA fallback.** Paths in `spa_routes` are matched longest-prefix-first (`/app` → `app.html`, `/settings` → `settings.html`, and so on); anything else that is not a real file is served `index.html`. Defaults include `/app`, `/settings`, `/register`, `/forgot-password`, `/reset-password`, `/oauth-callback`, `/error`, and `/invite`.
* **Invites.** With `invite_redirect: true` (default), `/invite/{code}` responds `302` with `/app.html?invite={code}`; the code is percent-encoded so it cannot inject extra query parameters.
* **Request hygiene.** `Authorization` is stripped from the ASGI scope for handled paths, and no `Access-Control-Allow-Origin` header is emitted for static assets.
* **Conditional requests.** ETags are derived from file mtime and size; `If-None-Match` yields `304 Not Modified`. Single `bytes=` ranges and `If-Range` are supported; multi-range requests fall back to the full body, and an unsatisfiable range returns `416` with `Content-Range: bytes */<size>`.
* **No active install.** If no valid install is available, the middleware sends its placeholder response rather than raising an error.

Every served response includes `Content-Type`, `Cache-Control`, the security headers listed below, and `Vary: Accept-Encoding`. Rate-limit headers are forwarded to the client. See [API reference](../api/index.md) for the REST surface this middleware deliberately leaves alone.

## Cache-Control

The values come from `static_client.cache_control` (`src/config_defaults.py`):

| Content | Header |
| --- | --- |
| Hashed assets under `/assets/`, `/js/`, `/css/` with a content hash | `public, max-age=31536000, immutable` |
| HTML entry points and generated `config.js` | `no-store, max-age=0` |
| Everything else | `public, max-age=300` |

Classification uses file extensions and hashed-name hints; a configured SPA route takes precedence over the suffix heuristic, so `/app/chunk.js` is served and rated as HTML rather than as a hashed asset.

## Security headers

`static_client.security_headers` is applied to every static response (`src/config_defaults.py`, `src/static_client/config.py`):

| Header | Default |
| --- | --- |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `geolocation=(), microphone=(self), camera=()` |
| `Content-Security-Policy` | Configurable; defaults to `self` sources with limited `data:`/`blob:` allowances. |

The canonical default in `src/config_defaults.py` and the typed dataclass in `src/static_client/config.py` differ slightly in their CSP string. Set `content_security_policy` explicitly in `config.yaml` if you depend on exact directive values.

## Rate limiting

There are two independent layers, both keyed by client IP. `X-Forwarded-For` is only honoured from configured trusted proxies.

| Layer | Configuration | HTML | Assets |
| --- | --- | --- | --- |
| Global route limiter | `rate_limiting.routes.static_client_html` / `static_client_assets` | 300 requests / 60 s, burst 100, hourly 6000 | 5000 requests / 60 s, burst 1000, hourly 180000 |
| Static middleware | `static_client.rate_limit.html` / `.assets` | 300 requests / 60 s, burst 60 | 1200 requests / 60 s, burst 120 |

The global defaults live in `src/config_defaults.py`; see [Rate limiting configuration](../deployment/configuration/config-rate-limiting.md) for the surrounding options. `static_client.rate_limit.enabled: false` disables only the middleware layer. Localhost requests (`127.0.0.1` or `::1`) that present a valid `X-Plexichat-Internal-Secret` header bypass the middleware check. If the shared limiter cannot answer, HTML requests fail closed with `429` while asset requests are allowed with a warning.

## Background updates

`service.py` starts a single `asyncio` task when `enabled` is true and the source is a GitLab release. It calls `manager.maybe_check()` in a worker thread and waits at least 15 seconds between checks (`auto_update_check_interval_seconds`, default `3600`, sets the interval; 15 seconds is the hard floor). The initial install runs synchronously during startup so the first browser request is servable, and it also reissues `config.js` so template changes take effect even when no new install happens. The task is signalled and awaited during shutdown.

## Disable the feature

```yaml
static_client:
  enabled: false
```

With `enabled: false`, no manager is created, no fetch or background task runs, and no middleware is installed. To keep installs but serve the client from a separate reverse proxy, set `serve: false` while leaving `enabled: true`.

## Verify a deployment

```bash
export BASE="https://chat.example.com"
curl -sSI "$BASE/app.html" | grep -iE '^(HTTP/|cache-control|etag|content-security-policy|x-frame-options):'
curl -sSI "$BASE/assets/" | grep -iE '^(HTTP/|cache-control|accept-ranges):'
curl -sS "$BASE/config.js" | head -c 200
```

The first command should show HTML as `no-store` with an ETag and the security headers. `config.js` should contain `window.PLEXICHAT_CONFIG` with the origin you expect.

## Related documentation

* [Static client configuration](../deployment/configuration/config-static-client.md) — all configuration keys.
* [Rate limiting configuration](../deployment/configuration/config-rate-limiting.md) — the global limiter used by the first layer.
* [API reference](../api/index.md) — REST endpoints that the middleware intentionally excludes.
