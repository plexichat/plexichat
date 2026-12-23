# Plexichat documentation

Plexichat is a self-hosted real-time messaging platform. The server provides
servers, channels, direct messages, voice and video, media uploads, roles and
permissions, bots, and the PlexiSuite apps through a REST API and a WebSocket
gateway.

This directory contains the narrative and operational documentation for the
Plexichat backend. The in-app documentation server mounts this tree at
`/docs/api` by default; the path is configurable through `docs.path`
(`src/api/app.py`, `src/api/routes/docs/config.py`).

For exact request and response schemas, use the generated OpenAPI document at
`/openapi.json` or the Swagger UI at `/docs`. Those paths come from
`api.openapi_url` and `api.docs_url` in `src/config_defaults.py`.

Examples in this repository use two placeholders:

| Placeholder | Meaning | Rendered value |
|---|---|---|
| `{{BASE_URL}}` (also `{{API_BASE_URL}}`) | REST base URL | `docs.base_url`, default `https://your-plexichat-host.example/api/v1` |
| `{{WS_URL}}` (also `{{WEBSOCKET_URL}}`) | WebSocket gateway (top level, not under the API prefix) | `docs.websocket_url`, default `wss://your-plexichat-host.example/gateway` |

The placeholders are substituted by `src/api/routes/docs/renderer.py`. A local development server actually listens on `http://127.0.0.1:8000/api/v1` and `ws://127.0.0.1:8000/gateway` (`server.host`, `server.port`, `api.api_prefix` in `src/config_defaults.py`); set `docs.base_url` / `docs.websocket_url` when the address a reader should use differs from the defaults above.

## Check that the server is reachable

These probes need no credentials and work against a fresh install:

```bash
# Minimal liveness/readiness probe: returns {"status":"ready"}
curl -fsS http://127.0.0.1:8000/api/v1/ready

# Detailed health: returns status="healthy", version, and advisory metrics
curl -fsS http://127.0.0.1:8000/api/v1/health

# Machine-readable API schema
curl -fsS http://127.0.0.1:8000/openapi.json | python -m json.tool | head -40
```

`GET /api/v1/ready` is intentionally minimal: it does not touch the database,
Valkey, or the filesystem. Use `GET /api/v1/health` for dependency and
cross-worker diagnostics. Both are defined in `src/api/routes/health.py` and
mounted under `config.api_prefix` by `src/api/app.py`. A root-level `GET
/health` delegates to the same handler.

## Documentation map

### Start here

| Page | What it covers |
|---|---|
| [Getting started](getting-started.md) | Installation, first run, and first authenticated request |
| [Documentation index](index.md) | Portal home and full navigation |
| [Configuration](configuration.md) | Configuration areas and file precedence |
| [Default configuration](default-config.md) | Shipped defaults and their source |
| [Features](features.md) | Feature map and license gates |

### API and gateway reference

| Page | What it covers |
|---|---|
| [API overview](api/index.md) | REST route groups under `/api/v1` |
| [Gateway overview](websocket/index.md) | WebSocket connection lifecycle |
| [Gateway opcodes](websocket/opcodes.md) | Numeric opcodes used on the wire |
| [Gateway intents](websocket/intents.md) | Event subscription intents |
| [Data types](data-types.md) | Snowflakes, schemas, and wire formats |
| [Errors](errors.md) | Error envelope and status codes |
| [OAuth scopes](oauth-scopes.md) | OAuth scope names and meanings |
| [Rate limits](rate-limits.md) | Buckets, defaults, and headers |

### Operations and administration

| Page | What it covers |
|---|---|
| [Deployment](deployment/index.md) | Deployment options and requirements |
| [Docker quick start](deployment/docker/quick-start.md) | Containers and Compose |
| [Database](database.md) | Schema and storage engine |
| [Migrations](migrations.md) | Applying, validating, and rolling back migrations |
| [Migration reference](migration-reference.md) | Authoritative migration list |
| [Admin surface](admin/index.md) | Administration UI and API |
| [Security](security.md) | Hardening, SSRF, and media-proxy guidance |
| [Performance](performance.md) | Tuning and capacity notes |
| [Client troubleshooting](troubleshooting/client-troubleshooting.md) | Client-side diagnostics |

### Developers and end users

| Page | What it covers |
|---|---|
| [Client development](client-development/index.md) | Building clients against the API and gateway |
| [CLI overview](cli/overview.md) | Command-line tools |
| [End-user guide](end-user/index.md) | Accounts, permissions, and security features |

## Conventions the server actually implements

These points are easy to get wrong. Each is backed by the named source file.

* The REST prefix is `/api/v1` (`api.api_prefix` in `src/config_defaults.py`).
  Do not write `/api` alone. The full API router is mounted at that prefix in
  `src/api/app.py` (`app.include_router(api_router, prefix=config.api_prefix)`).
* The WebSocket gateway is `GET /gateway` at the root of the server, **not**
  `/ws` and not under `/api/v1`: `@router.websocket("/gateway")` in
  `src/api/websocket/gateway.py`; `gateway_router` is mounted without a prefix
  in `src/api/app.py`.
* Create a channel with `channel_type`, for example
  `{"name": "general", "channel_type": "text"}`. The handler in
  `src/api/routes/servers/channels.py` reads `channel_type` (a legacy `type`
  alias is still accepted).
* `read_by` on a message is a list of `ReaderInfo` objects (`id`, `username`,
  `avatar_url`), not a list of IDs (`src/api/schemas/messages.py`).
* OAuth PKCE uses `S256` only and requires a `code_challenge`. The
  login/init route rejects a `code_verifier` supplied at that step; the
  verifier is required later at the callback, where it is hashed and checked
  against the stored challenge (`src/api/routes/auth/oauth.py`,
  `src/core/auth/oauth/pkce.py`).
* Reading another user's presence when you are neither a friend nor a member
  of a shared server returns `404`, not `403` (`src/api/routes/presence.py`).
* Bulk delete is `POST /api/v1/channels/{channel_id}/messages/bulk-delete` and
  accepts at most 100 message IDs; more returns `400`
  (`src/api/routes/messages/messages_crud/composer.py` and `delete.py`).
* The media proxy is `GET /api/v1/media/proxy?url=...`; the route checks the
  URL scheme before fetching (`src/api/routes/media.py`).
* Webhooks live under `/api/v1/webhooks`; execution is
  `POST /api/v1/webhooks/{webhook_id}/{token}` (`src/api/routes/webhooks.py`).
* Settings bulk update is `PUT /api/v1/users/@me/settings/bulk`
  (`src/api/routes/settings.py` and the `/users/@me/settings` prefix in
  `src/api/routes/__init__.py`).
* Shipped rate-limit defaults (`rate_limiting` in `src/config_defaults.py`,
  with aligned fallbacks in `src/core/ratelimit/config.py`) are global
  `25000` requests per `60` s, user `10000`, and IP `5000`. See
  [Rate limits](rate-limits.md) for bursts and windowed limits.

## How configuration is discovered

`setup_config()` in `src/server/config_loader.py` resolves the config file in
this order:

1. An explicit path: `--config PATH` on the command line, or the
   `PLEXICHAT_CONFIG` environment variable. Whichever is set wins.
2. Otherwise, the first existing file from `config_file_candidates()` in
   `src/runtime_paths.py`:
   1. The user config directory: `$PLEXICHAT_CONFIG_DIR/config.yaml` when that
      variable is set; otherwise `~/.config/plexichat/config.yaml` on a
      standard Linux install (`$XDG_CONFIG_HOME/plexichat` if overridden), or
      `~/.plexichat/config/config.yaml` on a legacy install.
   2. `/etc/plexichat/config.yaml` on Linux (read-only system config).
   3. `config/config.yaml` in the checkout — a development fallback only.
3. If none of those files exists, the user config path from step 2.1 is used
   as the default.

Environment overrides are applied **after** the file is loaded, so they win
over both the file and the built-in defaults. `_apply_env_overrides()` in
`src/server/config_loader.py` handles `DATABASE_URL`, `POSTGRES_*`, `DB_POOL_*`,
`VALKEY_ENABLED`, `VALKEY_PORT`, `VALKEY_DB`, `VALKEY_CONNECTION_POOL`,
`SCANNER_*`, `SEARCH_*`, `MONITORING_*`, and `LOG_LEVEL`. Note that
`PLEXICHAT_SYSTEM_KEY` is read directly by the encryption/keyring layer (for
example `src/utils/encryption/core/keyring.py`); it is **not** a
`setup_config()` override.

## Editing these docs

* Keep examples runnable against the current codebase and prefer the two
  placeholders above over hard-coded hosts.
* Use code font for paths, keys, and identifiers (for example
  `src/config_defaults.py`, `api.api_prefix`).
* Prefer tables for option lists and numbered steps for procedures.
* Cite source files by repository-relative path, not by line number.
* When a page would duplicate the OpenAPI schema, link to `/openapi.json`
  instead of copying it.
* Check that every relative Markdown link in a page points at a file that is
  committed in this repository.

## Related files in the repository

* [Main README](../README.md)
* [Docker stack README](../docker/README.md)
* [Compose file](../docker/docker-compose.yml)
