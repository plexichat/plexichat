# Static client serving

The backend can serve the official web client (`plexichat-client`, a Vite build)
directly, without a separate Nginx or static-file server. When enabled, the
backend downloads a GitLab release, verifies its SHA-256 checksum, unpacks it to
disk, and serves it through an ASGI middleware that adds per-type cache headers,
security headers, rate limiting, ETag/304 revalidation, HTTP Range support, and
SPA fallback.

This feature is optional and off by default (`static_client.enabled: false` in
`src/config_defaults.py`). The implementation lives in `src/static_client/`:
`config.py` (typed config and loader), `fetcher.py` (GitLab download, checksum
verification, version pruning), `manager.py` and `service.py` (install
lifecycle), and `router.py` (`StaticClientMiddleware`). The middleware is
installed from `src/api/app.py`.

## When to use it

- **One deployment surface.** A single container, domain, and CORS configuration.
- **Checksummed releases.** `dist.zip` is verified against the published
  `dist.zip.sha256` sidecar before install; a mismatch aborts the install.
- **Rollback friendly.** The active build plus up to four recent builds are
  retained; older versions are pruned (`prune_old_versions`, `max_total=5`, in
  `src/static_client/fetcher.py`).
- **Client-like hosting.** Hashed assets get long-lived immutable caching, HTML
  is never cached, and unknown paths fall back to the SPA entry point.

Do not enable it if a dedicated reverse proxy or CDN already serves the client;
keep a single layer responsible for the static files.

## How it works

1. On startup the service reads the merged `static_client` configuration
   (`src/config_defaults.py` plus `config.yaml`) and the server version.
2. It selects the newest release compatible with the `version_pin` policy.
3. It downloads `dist.zip` and `dist.zip.sha256` from the GitLab Releases API
   (`src/static_client/fetcher.py`).
4. It computes the SHA-256 of the archive and compares it with the sidecar.
   Verification is required by default (`GitLabConfig.require_sha256 = True`);
   a mismatch aborts the install.
5. It unpacks the archive to `<install_dir>/<version>/` and atomically writes the
   active version to `<install_dir>/current_version`.
6. It writes a runtime `config.js` into the dist root (see
   [Config injection](#config-injection)).
7. `StaticClientMiddleware` serves `GET`/`HEAD` requests for non-API paths. It is
   installed as the outermost ASGI middleware in `src/api/app.py`, so static
   paths never reach the authentication or global rate-limit middlewares.

### Version pin policies

- `match_server` — the canonical shipped default in `src/config_defaults.py`.
  Install the highest build with the same stage, major version, and minor
  version as the server. This is the safest option.
- `latest` — the typed `StaticClientConfig` fallback when the key is absent
  (`src/static_client/config.py`). Installs the newest release for the same
  stage and major version regardless of minor version.
- An explicit version such as `1.0.0a239` — pin exactly that release.

Because the typed dataclass and the canonical defaults disagree on `version_pin`
(and on `auto_update`), declare both explicitly in `config.yaml`.

## Configuration

The minimum configuration to enable the feature is:

```yaml
static_client:
  enabled: true
  git_lab:
    project_id: 2
```

Set the GitLab token in the environment before starting the server:

```bash
export PLEXICHAT_GITLAB_TOKEN="glpat-xxxxxxxxxxxxxxxxxxxx"
```

The loader reads it through `GitLabConfig.resolved_token()`
(`os.environ.get(private_token_env)`); the default variable name is
`PLEXICHAT_GITLAB_TOKEN`. Create a GitLab access token with the `read_api`
scope.

Key settings (canonical defaults from `src/config_defaults.py`):

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Master switch; set `true` to fetch releases and install the middleware. |
| `serve` | `true` | Serve files when enabled. `false` manages installs without serving. |
| `install_dir` | `<data_dir>/client` | Unpack directory (`~/.plexichat/client` by default). `~` is expanded and a relative value falls back to the default in `src/static_client/config.py`. |
| `source` | `gitlab_release` | Release source. |
| `version_pin` | `match_server` | Version selection policy (see above). |
| `auto_update` | `false` | Background task checks for new releases. The typed fallback is `true`; declare it explicitly. |
| `auto_update_min_age_seconds` | `3600` | Minimum age of a release before install. |
| `auto_update_check_interval_seconds` | `3600` | Interval between update checks. |
| `max_zip_size_bytes` | `104857600` | Reject a download whose `Content-Length` exceeds 100 MiB; the same value caps the in-memory buffer. |
| `log_downloads` | `false` | Log each successful install with version and path. |
| `invite_redirect` | `true` | Redirect `/invite/{code}` to `/app.html?invite={code}`. |

For the complete reference, see
[Static client configuration](../deployment/configuration/config-static-client.md)
and the general [configuration reference](../configuration.md).

## File layout

```text
<install_dir>/                       # defaults to ~/.plexichat/client
├── current_version                  # single-line file with the active version
├── 1.0.0a239/                       # unpacked Vite dist for this version
│   ├── index.html
│   ├── app.html
│   ├── config.js                    # generated by the backend after install
│   ├── favicon.svg
│   └── assets/
└── ...                              # up to four additional recent versions
```

## Serving behavior

`StaticClientMiddleware` handles only `GET` and `HEAD` requests for paths it
considers its own; other methods and API/admin/docs paths pass through to the
normal ASGI app. On a handled request it:

- strips any inbound `Authorization` header from the ASGI scope;
- applies SPA routing and the invite redirect before rate limiting;
- runs the static rate-limit tier described below;
- serves `/config.js` dynamically so `serverUrl` reflects the request origin;
- adds ETag revalidation (`If-None-Match` returns `304`) and byte-range support
  (`Range` returns `206`, with `Accept-Ranges` and `Content-Range` headers).

It never emits `Access-Control-Allow-Origin` for static files, so cross-origin
reads remain governed by the configured CORS allowlist
(`src/static_client/router.py`).

Excluded prefixes are derived from runtime configuration (`api.api_prefix`,
`admin_ui.path`, and `docs.path`) plus fixed excludes such as `/gateway`,
`/health`, `/status`, `/openapi.json`, and `/public/license/*`. This prevents the
SPA fallback from shadowing real API routes.

## Cache-Control

The backend sends different `Cache-Control` values by content type
(`static_client.cache_control` in `src/config_defaults.py`):

| Content type | Header value |
| --- | --- |
| Hashed assets under `/assets/`, `/js/`, `/css/` | `public, max-age=31536000, immutable` |
| HTML entry points | `no-store, max-age=0` |
| Everything else | `public, max-age=300` |

## Security headers

The middleware adds the following headers to every static response
(`static_client.security_headers` in `src/config_defaults.py`):

| Header | Default value |
| --- | --- |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `geolocation=(), microphone=(self), camera=()` |
| `Content-Security-Policy` | Configurable; see below |

The canonical CSP allows `'self'` for scripts and styles, `data:`/`blob:` for
fonts, images, and media, and `connect-src` with localhost exceptions plus
`wss:`. The typed default in `src/static_client/config.py` is slightly narrower
(`connect-src 'self' wss:`); the canonical `config_defaults.py` value is what the
loader uses when no override is present. See the
[security overview](../security.md) for the broader posture.

## Rate limiting

Two per-IP layers protect static routes.

### Layer 1: global rate limiter (`rate_limiting.routes`)

Defined in `src/config_defaults.py`:

| Route | Requests / 60 s | Burst | Hourly limit |
| --- | --- | --- | --- |
| `static_client_html` (HTML pages and SPA fallback) | 300 | 100 | 6000 |
| `static_client_assets` (JS, CSS, images, `config.js`) | 5000 | 1000 | 180000 |

Override these under `rate_limiting.routes.static_client_html` and
`rate_limiting.routes.static_client_assets`. See [rate limits](../rate-limits.md).

### Layer 2: static client middleware (`static_client.rate_limit`)

Defined in `src/config_defaults.py` and `src/static_client/config.py`:

| Tier | Requests / 60 s | Burst |
| --- | --- | --- |
| `html` | 300 | 60 |
| `assets` | 1200 | 120 |

Configure this layer under `static_client.rate_limit.html` and
`static_client.rate_limit.assets`. Set `static_client.rate_limit.enabled: false`
to disable only this layer without affecting the global limiter.

The HTML tier **fails closed**: if the shared limiter cannot answer, HTML is
denied with `429` and a loud error log. The asset tier **fails open** with a
warning, since hashed files are cheap and cacheable
(`src/static_client/router.py`).

A localhost client that also presents the correct `X-Plexichat-Internal-Secret`
header is treated as a trusted self-test request and bypasses both layers.

## SPA fallback

The middleware serves the SPA fallback when the path is not an excluded
API/admin/docs/gateway path and is not a handled static file. Paths under static
prefixes such as `/assets/`, `/css/`, `/js/`, `/favicon`, `/config.js`, and paths
with hashed asset extensions are served as files rather than fallback HTML.

For the remaining paths:

- If the path starts with a `spa_routes` prefix, the mapped HTML file is served.
  Prefixes are matched longest-first (`config.sorted_spa_routes()` in
  `src/static_client/config.py`), so `/app` serves `app.html`.
- Any other unknown path is served `index.html` so the client-side router can
  handle navigation.
- When `invite_redirect` is `true` (the default), `/invite/{code}` returns a
  `302` to `/app.html?invite={code}` with the code percent-encoded.

Default `spa_routes` (`src/config_defaults.py`):

```yaml
spa_routes:
  "/app": "app.html"
  "/settings": "settings.html"
  "/register": "register.html"
  "/forgot-password": "forgot-password.html"
  "/reset-password": "reset-password.html"
  "/oauth-callback": "oauth-callback.html"
  "/error": "error.html"
  "/invite": "app.html"
```

## Config injection

After each install the backend writes a runtime `config.js` to the distribution
root (`static_client.config_injection` in `src/config_defaults.py`):

```yaml
static_client:
  config_injection:
    enabled: true
    filename: "config.js"
    public_server_url: ""
    content: 'window.PLEXICHAT_CONFIG = { serverUrl: "{origin}", hideServerField: true, defaultTheme: "ocean", version: "{version}" };'
```

- When `public_server_url` is empty, `serverUrl` is derived from the request
  `Host`/`Origin` header, so one build works on any hostname.
- Set `public_server_url` only when a proxy rewrites `Host` and a specific origin
  must be pinned. In Docker, `PLEXICHAT_PUBLIC_SERVER_URL` takes precedence over
  the YAML value (`src/static_client/config.py`).
- `{origin}` and `{version}` are replaced at install time. Set `enabled: false`
  if you ship your own `config.js`.

## GitLab source

The backend pulls releases from the GitLab Releases API:

```yaml
static_client:
  git_lab:
    project_id: 2
    api_url: "https://gitlab.plexichat.com/api/v4"
    private_token_env: "PLEXICHAT_GITLAB_TOKEN"
    verify_tls: true
    request_timeout_seconds: 30
```

Set the token named by `private_token_env` in the environment. Every redirect
hop is re-checked against the shared outbound SSRF gate, with a maximum of five
hops (`src/static_client/fetcher.py`).

## Disable the feature

To run Plexichat behind a separate Nginx or CDN, set:

```yaml
static_client:
  enabled: false
```

When disabled, the middleware is not installed, no fetches run, and the fallback
routes are not registered.

## Verify the install

With the server running and the feature enabled, check the cache and security
headers on a hashed asset and on an HTML entry point:

```bash
BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
curl -sS -D - "$BASE_URL/config.js" -o /dev/null | grep -iE 'HTTP/|cache-control|content-security-policy'
curl -sS -D - "$BASE_URL/app" -o /dev/null | grep -iE 'HTTP/|location|cache-control'
```

`config.js` should carry the `public, max-age=300` value, the SPA route `/app`
should serve `app.html`, and both responses should include the configured
security headers. An unknown path falls back to `index.html`:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' "$BASE_URL/some/client/route"   # 200 (index.html)
```

## Related documentation

- [Static client configuration](../deployment/configuration/config-static-client.md)
- [Configuration reference](../configuration.md)
- [Rate limits](../rate-limits.md)
- [Security overview](../security.md)
