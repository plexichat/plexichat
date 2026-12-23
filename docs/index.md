# Plexichat backend documentation

Plexichat is a self-hosted real-time messaging platform. It gives you servers, channels, direct messages, voice and video calls, file uploads, roles and permissions, bots, and the PlexiSuite apps. The backend exposes a REST API under `/api/v1` and a WebSocket gateway at `/gateway` so the web client and custom clients can connect to it.

This portal is the narrative documentation for the backend: installation, configuration, deployment, API route-group guides, gateway guides, and reference material. For exact request and response schemas, use the generated OpenAPI documentation.

Current server version: **1.0.0a253** — see [Versioning and updates](deployment/versioning.md) for the release scheme.

## Documentation surfaces

| Surface | Default path | Config key | What it gives you |
| --- | --- | --- | --- |
| Narrative docs (this portal) | `/docs/api` | `docs.path` | Guides and reference rendered by the backend (`src/api/app.py`) |
| Swagger UI | `/docs` | `api.docs_url` | Interactive request builder |
| ReDoc | `/redoc` | `api.redoc_url` | Readable schema reference |
| OpenAPI JSON | `/openapi.json` | `api.openapi_url` | Machine-readable spec |

These defaults live in `src/config_defaults.py` and are mounted by `src/api/app.py`. The narrative docs path is configurable through `docs.path`; the API documentation URLs come from the `api` config block.

## Start here

| Guide | What it covers |
| --- | --- |
| [Getting started](getting-started.md) | Install, configure, run, and verify a server; first REST and gateway requests |
| [Features](features.md) | Feature map with links to configuration and API reference |
| [Data types](data-types.md) | Snowflake IDs, timestamps, and common formats |
| [Permissions](end-user/permissions.md) | Permission categories and individual permission reference |
| [CLI reference](cli/overview.md) | Every `python main.py` subcommand and flag |
| [Default configuration](default-config.md) | Complete config reference with built-in defaults |

## Documentation map

### Configuration

- [Configuration overview](configuration.md) — how `config.yaml` is discovered and merged.
- [Default configuration reference](default-config.md) — every key with its built-in default.
- Subsystem guides: [Authentication](deployment/configuration/config-authentication.md), [Database](deployment/configuration/config-database.md), [Valkey](deployment/configuration/config-valkey.md), [Media](deployment/configuration/config-media.md), [Voice](deployment/configuration/config-voice.md), [WebSocket](deployment/configuration/config-websocket.md), [Search](deployment/configuration/config-search.md), [Rate limiting](deployment/configuration/config-rate-limiting.md), [API and server](deployment/configuration/config-api.md), [Email](deployment/configuration/config-email.md), [Embeds and URL preview](deployment/configuration/config-embeds.md), [Static client](deployment/configuration/config-static-client.md).
- [Licensing](deployment/licensing.md) — license files, environment configuration, hot-swapping, and feature gating.

### Deployment and operations

- [Deployment overview](deployment/index.md) — installation, hardening, scaling, monitoring, and backup.
- [Getting started](deployment/getting-started.md) — step-by-step production deployment.
- [Requirements](deployment/requirements.md) and [architecture overview](deployment/overview.md).
- [Docker deployment](deployment/docker/index.md) — container stack, quick start, configuration, development, production, health checks, troubleshooting, and architecture. Sub-pages: [quick start](deployment/docker/quick-start.md), [configuration](deployment/docker/configuration.md), [development workflow](deployment/docker/development-workflow.md), [production setup](deployment/docker/production-setup.md), [connection pooling](deployment/docker/connection-pooling.md), [health checks](deployment/docker/healthchecks.md), [architecture](deployment/docker/architecture.md), [troubleshooting](deployment/docker/troubleshooting.md).
- [Hardened deployment profile](deployment/hardened.md) and [admin hardening](admin-hardening.md).
- [Versioning and updates](deployment/versioning.md), [SQLite to PostgreSQL migration](deployment/postgres-migration.md), [disaster recovery](deployment/disaster-recovery.md), [load testing](deployment/load-testing.md).
- [Security best practices](security.md) and [performance tuning](performance.md).
- [Rate limits](rate-limits.md), [errors](errors.md), [OAuth scopes](oauth-scopes.md).

### REST API

- [API reference](api/index.md) — route groups, authentication, capabilities, and conventions. The [API README](api/README.md) gives the directory overview.
- Core groups: [Authentication](api/authentication.md), [Users](api/users.md), [Settings](api/settings.md), [Relationships](api/relationships.md), [Servers](api/servers.md), [Channels](api/channels.md), [Messages](api/messages.md), [Reactions](api/reactions.md), [Presence](api/presence.md), [Webhooks](api/webhooks.md), [Avatars](api/avatars.md), [Emojis](api/emojis.md), [Soundboard](api/soundboard.md), [Features](api/features.md).
- Additional groups: [Search](api/search.md), [Notifications](api/notifications.md), [Polls](api/polls.md), [Voice](api/voice.md), [Media](api/media.md), [Reports](api/reports.md), [Feedback](api/feedback.md), [Telemetry](api/telemetry.md), [System](api/system.md), [Admin](api/admin.md).

### WebSocket gateway

- [Gateway overview](websocket/index.md) and [directory README](websocket/README.md).
- [Connection flow](websocket/connection.md), [events](websocket/events.md), [intents](websocket/intents.md), [opcodes](websocket/opcodes.md), [close codes](websocket/close-codes.md).
- The gateway endpoint is `/gateway`, implemented by `gateway_endpoint` in `src/api/websocket/gateway.py`.

### Administration

- [Admin documentation](admin/index.md) — RBAC, approval workflows, audit logging, DSAR export, user and server management, operations, security, and troubleshooting. Guides: [get started](admin/getting-started.md), [RBAC](admin/rbac.md), [approval workflows](admin/approval-workflows.md), [audit logging](admin/audit-logging.md), [data export (DSAR)](admin/data-export.md), [security](admin/security.md), [user management](admin/user-management.md), [account-purge residue check](admin/purge-residue-check.md), [server management](admin/server-management.md), [operations](admin/operations.md), [troubleshooting](admin/troubleshooting.md).

### End users

- [End-user guide](end-user/index.md) — [get started](end-user/getting-started.md), [password guidance](end-user/password-guidance.md), [two-factor authentication](end-user/two-factor-authentication.md), [passkeys](end-user/passkeys.md), [permissions](end-user/permissions.md), [acoustic defense](end-user/acoustic-defense.md), [access blocked](end-user/access-blocked.md), [security logout](end-user/security-logout.md).

### Client and bot developers

- [Client development](client-development/index.md) — [building a client](client-development/building-a-client.md), [WebSocket](client-development/websocket.md), [OAuth integration](client-development/oauth-integration.md).
- [Bot development](bots/index.md) — application and bot tokens, gateway connection, intents, interactions, rate limits, and hosting.

### PlexiSuite and feature areas

- [PlexiSuite](suite/) — what the core platform owns, what each suite app owns, and the Stash and Sum domains.
- [Artifacts](features/artifacts.md) and [static client](features/static-client.md).

### Data and reference

- [Database](database.md), [migrations](migrations.md), [migration reference](migration-reference.md), [keyrings](keyrings.md), [claim matrix](claim-matrix.md).

### Troubleshooting

- [Client troubleshooting](troubleshooting/client-troubleshooting.md), [admin troubleshooting](admin/troubleshooting.md), [Docker troubleshooting](deployment/docker/troubleshooting.md), [disaster recovery](deployment/disaster-recovery.md).

## CLI quick reference

Every operation goes through `python main.py [global-options] <subcommand>`; with no subcommand, `start` is assumed. Global options (`--config`, `--host`, `--port`) come before the subcommand. The full flag list is in the [CLI reference](cli/overview.md).

| Subcommand | Purpose |
| --- | --- |
| `start` | Start the API server (default) |
| `pre-flight` | Run full startup validation without binding a port |
| `self-test` | Boot and run the API self-test suite (`--status`, `--unlicensed`, `--purge-residue`, `--base-url`) |
| `create-config` | Write a default `config.yaml` and exit |
| `version` | Print the server version and exit |
| `rotate-secrets` | Regenerate `applications.webhook_signature_secret` |
| `reset-admin-password` | Create a fresh random admin password |
| `migrate-db` | Apply pending migrations (`--dry-run` simulates them) |
| `migrate-kek` | Validate, migrate, or roll back keyrings (`--kek-validate`, `--kek-all`, `--kek-rollback`, `--kek-dry-run`) |

These subcommands are defined by the argument parser in `src/cli/main.py`.

## Configuration and environment

`src/server/config_loader.py` resolves the config file in this order:

1. `--config PATH` or `PLEXICHAT_CONFIG`, used directly.
2. The first existing file of the user config (`$PLEXICHAT_CONFIG_DIR/config.yaml` when set; otherwise `$XDG_CONFIG_HOME/plexichat/config.yaml`, or `~/.plexichat/config/config.yaml` for a legacy install), then `/etc/plexichat/config.yaml` on Linux, then `<repo>/config/config.yaml`.
3. If none exists, the user config path is the default.

The YAML is deep-merged over the built-in defaults from `src/config_defaults.py`, then environment-variable overrides are applied. Boolean values accept `true`, `1`, or `yes` (case-insensitive).

Frequently used variables include `PLEXICHAT_CONFIG`, `HOST`, `PORT`, `DATABASE_URL` / `POSTGRES_*`, `DB_POOL_*`, `VALKEY_*`, `SEARCH_*`, `LOG_LEVEL`, `MONITORING_*`, `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY`, and `NO_STRICT_CONFIG`. The Compose stack also reads `BACKEND_VERSION`, `CLIENT_VERSION`, `S3_*`, and `BACKUP_RESTIC_PASSWORD` from `.env`. See [Getting started](getting-started.md) and the [CLI reference](cli/overview.md).

## Runtime endpoints

With the defaults (`server.host` `127.0.0.1`, `server.port` `8000`, `api.api_prefix` `/api/v1`), the server itself listens on `http://127.0.0.1:8000`, and the gateway on `ws://127.0.0.1:8000/gateway`. In documentation pages, `{{BASE_URL}}` and `{{WEBSOCKET_URL}}` render `docs.base_url` and `docs.websocket_url` instead (defaults in the [documentation README](README.md)); set those keys when the public origin differs from the listening address.

| Endpoint | Method | Description |
| --- | --- | --- |
| `{{BASE_URL}}` | — | REST API base (`http://127.0.0.1:8000/api/v1`) |
| `{{WEBSOCKET_URL}}` | — | WebSocket gateway (`ws://127.0.0.1:8000/gateway`) |
| `/api/v1/ready` | `GET` | Readiness probe; returns once HTTP is bound (`src/api/routes/health.py`) |
| `/api/v1/health` | `GET` | Deep health check (database, events, cross-worker listener); also served at `/health` |
| `/api/v1/version` | `GET` | Running build and minimum supported client (`src/api/routes/version.py`) |
| `/api/v1/version/negotiate` | `POST` | Client compatibility negotiation |
| `/api/v1/status` | `GET` | Server state, version, and uptime |
| `/api/v1/capabilities` | `GET` | Public capability/feature state; no token required |

The running build is `1.0.0a253` (`src/server/lifecycle.py`). Health and readiness endpoints are implemented in `src/api/routes/health.py`, version and status endpoints in `src/api/routes/version.py`, and the gateway in `src/api/websocket/gateway.py`.
