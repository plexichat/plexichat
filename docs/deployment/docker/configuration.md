# Docker configuration

This page explains how Plexichat is configured when it runs through the
repository's `docker/docker-compose.yml`. It covers where values come from, which
variables the services actually read, how Compose profiles change the stack,
and how to verify the result.

Commands on this page are shown as plain `docker compose`. When you run them from the repository checkout, select the file explicitly: `docker compose --project-directory . -f docker/docker-compose.yml …` (the project directory keeps `.env` and the `./config` mount anchored at the checkout rather than at `docker/`).

All defaults below were taken from the committed
[`.env.example`](../../../.env.example),
[`docker/docker-compose.yml`](../../../docker/docker-compose.yml),
[`docker/Dockerfile`](../../../docker/Dockerfile),
[`src/server/config_loader.py`](../../../src/server/config_loader.py), and
[`src/config_defaults.py`](../../../src/config_defaults.py). Values labelled
"built-in" come from `config_defaults.py`; values labelled "example" come from
`.env.example`. Where the two differ, both are shown.

For a first run, start with [Quick start](quick-start.md); for an overview of
the stack, see [Docker deployment](index.md).

## How configuration reaches the backend

There are three distinct layers. Keeping them separate avoids most
configuration mistakes.

1. **Compose builds the container environment.** Services that need secrets
   declare `env_file: .env`. A service's `environment:` block is applied on
   top and wins when both define the same name. The `client` Nginx container
   deliberately has **no** `env_file` — it only receives the public
   `PLEXICHAT_CONNECT_SRC` value, so the database, Valkey, S3 and restic
   secrets are never exposed to the perimeter service. The optional
   `meilisearch` and `elasticsearch` services follow the same rule.
2. **The backend loader applies environment overrides.** `setup_config()` in
   `src/server/config_loader.py` loads the config file and deep-merges it over
   the programmatic defaults from `src/config_defaults.py`, then
   `_apply_env_overrides()` patches the `database`, `monitoring`, `logging`,
   `media`, `valkey` and `search` sections from the container's environment.
   Effective precedence inside the process is therefore:
   **container environment > config file > built-in defaults**.
3. **`${VAR}` interpolation is a Compose-time operation.** Shell variables and
   the `.env` file resolve `${VAR:-default}` placeholders in
   `docker/docker-compose.yml` (image references and some `environment:` entries)
   when you run `docker compose`. A host `export` only affects placeholders
   that the Compose file actually interpolates; it does not change values
   that reach a container solely through `env_file`.

The backend reads its config from `/app/config/docker-config.yaml`
(`PLEXICHAT_CONFIG`, set in Compose). The host `./config` directory is mounted
writable at `/app/config` because the server **rewrites that file on every
start**: it applies the environment overrides through `config.set()` (which
persists) and fills in `media.signing_key` on first boot. Do not mount it
read-only, and treat `.env` — not the generated file — as the input you edit.
The committed [`docker/runtime/client-config.js`](../../../docker/runtime/client-config.js)
is mounted read-only into the client as `/usr/share/nginx/html/config.js`.

The image runs as UID/GID `10001`. Application state lives in the `plexichat_home`
volume mounted at `/home/plexichat/.plexichat`; it must not be moved under
`/root`, which is mode `0700` and owned by root.

## Set up the environment file

Create `.env` with restrictive permissions and replace every placeholder:

```bash
umask 077
cp .env.example .env
chmod 600 .env
# Edit .env: set the required values listed below to strong, unique secrets.
```

Never commit `.env`. There are no deploy shell scripts committed in this
repository, so generate the file yourself from `.env.example` (the
[Quick start](quick-start.md) guide also points to the API environment
generator).

Set immutable release tags for the Plexichat server and client images and start the stack:

```bash
BACKEND_VERSION=1.0.0a253 CLIENT_VERSION=1.0.0a154 docker compose up -d
```

`BACKEND_VERSION` and `CLIENT_VERSION` are required. Compose uses `:?` so an
unset or empty value fails immediately, and the supply-chain checks documented
in `.env.example` and `docker/docker-compose.yml` refuse `latest`, `dev` and other
floating tags. `ALLOW_UNPINNED_IMAGES=1` is the explicit, audited override for
non-production use only.

Apply later changes by recreating the affected containers:

```bash
docker compose up -d        # Compose detects changed env/config and recreates
# or, for a full restart:
docker compose down
docker compose up -d
```

## Required settings (fail fast)

These are enforced by Compose interpolation; an unset or empty value stops
startup rather than silently starting an unauthenticated service.

| Variable | Used by | Compose requirement |
| --- | --- | --- |
| `BACKEND_VERSION` | `backend`, `backup` images | `:?` — pinned tag/digest ref |
| `CLIENT_VERSION` | `client` Nginx image | `:?` — pinned tag/digest ref |
| `POSTGRES_PASSWORD` | `db` | `:?` — fail rather than start with no auth |
| `VALKEY_PASSWORD` | `valkey` | `:?` — used by `--requirepass` |
| `S3_ACCESS_KEY` | `rustfs`, `rustfs-init` | `:?` — also the RustFS console login |
| `S3_SECRET_KEY` | `rustfs`, `rustfs-init` | `:?` |
| `BACKUP_RESTIC_PASSWORD` | `backup` | `:?` — restic `RESTIC_PASSWORD` |

## Environment variable reference

### Images and registry

| Variable | Default | Notes |
| --- | --- | --- |
| `BACKEND_VERSION` | none (required) | Tag/digest for `backend` and `backup`; `.env.example` uses the placeholder `REPLACE_WITH_PINNED_RELEASE_TAG` |
| `CLIENT_VERSION` | none (required) | Tag/digest for the `client` Nginx image |
| `CI_REGISTRY_IMAGE` | `gitlab.plexichat.com/plexichat/plexichat` | Prefix for backend/backup; the client's own default is `gitlab.plexichat.com/plexichat/plexichat-client` |
| `ALLOW_UNPINNED_IMAGES` | `0` | Audited override for mutable tags in non-production; documented in `.env.example` and Compose comments |
| `CI_REGISTRY_INSECURE` | `false` | Explicit opt-in for an insecure local registry (`.env.example`) |

The backend image is built from [`docker/Dockerfile`](../../../docker/Dockerfile), which is
based on `python:3.14.8-slim-trixie`, installs runtime libraries, then drops
the compiler toolchain and runs as the non-root `plexichat` user. Third-party
images in Compose are digest-pinned; keep `docker/image-digests.lock.json` and the SBOM
current as described in the Compose header.

### Database

| Variable | Default | Notes |
| --- | --- | --- |
| `POSTGRES_HOST` | `db` (example); `localhost` (built-in) | Service name on the internal network |
| `POSTGRES_PORT` | `5432` | Loader accepts `1`–`65535` |
| `POSTGRES_USER` | `plexichat` (example); `postgres` (built-in) | |
| `POSTGRES_PASSWORD` | required in Compose; built-in fallback empty | Set a strong unique value |
| `POSTGRES_DBNAME` | `plexichat` | Compose maps it to `POSTGRES_DB` |
| `POSTGRES_SSLMODE` | `disable` (example); `prefer` (built-in) | Passed through as a string |

The loader also accepts a `DATABASE_URL` instead of the individual
`POSTGRES_*` settings. A `postgres://` or `postgresql://` URL is parsed into
host, port, user, password, dbname and `sslmode` (`prefer` unless a `sslmode`
query parameter is supplied); a `sqlite:///` URL selects SQLite and a path.
When `DATABASE_URL` is set, the individual `POSTGRES_*` overrides are skipped.

### Connection pooling

| Variable | Default | Notes |
| --- | --- | --- |
| `DB_POOL_MIN_CONNECTIONS` | `5` | Minimum connections; loader requires `>= 0` |
| `DB_POOL_MAX_CONNECTIONS` | `20` (example); `100` (built-in) | Maximum connections; loader requires `>= 0` |
| `DB_POOL_CONNECT_TIMEOUT` | `10` | Seconds; loader requires `>= 0` |
| `DB_POOL_MAX_IDLE_TIME` | `300` | Seconds |
| `DB_POOL_VALIDATION_INTERVAL` | `60` | Seconds |
| `DB_POOL_ENABLE_VALIDATION` | `true` | Boolean (`true`, `1`, `yes` are truthy) |
| `DB_POOL_VALIDATION_QUERY` | `SELECT 1` | Only `SELECT 1`, `SELECT 1;` and `SELECT version();` are accepted; anything else is rejected and replaced with `SELECT 1` |

The built-in pool also carries SQLite-oriented keys (`cache_size_kb`,
`mmap_size`, `journal_size_limit`, `temp_store`, `idle_reclaim_seconds`) that
have no environment override. See [Connection pooling](connection-pooling.md)
for tuning guidance.

### Valkey

| Variable | Default | Notes |
| --- | --- | --- |
| `VALKEY_HOST` | `valkey` (example); `localhost` (built-in) | Service name on the internal network |
| `VALKEY_PORT` | `6379` | Loader accepts `1`–`65535` |
| `VALKEY_PASSWORD` | required in Compose; built-in fallback empty | Compose refuses to start with an empty `--requirepass` |
| `VALKEY_ENABLED` | `true` (example); `false` (built-in) | Boolean override |
| `VALKEY_DB` | `0` (built-in) | Optional env override |
| `VALKEY_CONNECTION_POOL` | `50` | Sets `valkey.connection_pool.max_connections` |

Compose starts Valkey with `--appendonly yes` and uses `REDISCLI_AUTH` in the
health check so the password never appears in process arguments. Valkey is
required when you scale the backend: cross-worker event dispatch, session
tracking, rate limiting and Snowflake IDs are Valkey-backed.

### RustFS / S3 storage

| Variable | Default | Notes |
| --- | --- | --- |
| `S3_BUCKET` | `plexichat-media` | Created by the `rustfs-init` one-shot job |
| `S3_REGION` | `us-east-1` | |
| `S3_ENDPOINT` | `http://rustfs:9000` | S3 API on the internal network |
| `S3_ACCESS_KEY` | required | Also the RustFS console login |
| `S3_SECRET_KEY` | required | Also the RustFS console login |
| `S3_PUBLIC_URL` | empty | Public base URL for media, if you use one |
| `RUSTFS_ADDRESS` | `0.0.0.0:9000` | S3 listen address |
| `RUSTFS_CONSOLE_ADDRESS` | `0.0.0.0:9001` | Console listen address |
| `RUSTFS_VOLUMES` | `/data/rustfs` | Data path inside the container |
| `RUSTFS_CORS_ALLOWED_ORIGINS` | empty | Keep empty so storage stays private; `.env.example` shows `*` as a commented example |

RustFS runs as UID/GID `10001:10001`; the `rustfs-perms` init container fixes
volume ownership before it starts. Ports `9000`/`9001` are exposed internally
only — add a temporary `ports` override if you need direct debugging access.

### Backup

| Variable | Default | Notes |
| --- | --- | --- |
| `BACKUP_RESTIC_PASSWORD` | required | Repository password; `RESTIC_REPOSITORY` is fixed to `/repo` |
| `BACKUP_SCHEDULE` | `0 2 * * *` | supercronic schedule |
| `BACKUP_KEEP_DAILY` | `7` | Snapshots retained |
| `BACKUP_KEEP_WEEKLY` | `4` | Snapshots retained |
| `BACKUP_KEEP_MONTHLY` | `6` | Snapshots retained |
| `BACKUP_KEEP_YEARLY` | `0` | Snapshots retained |
| `BACKUP_INCLUDE_DB` | `true` | Include a PostgreSQL dump |
| `BACKUP_INCLUDE_HOME` | `true` | Include `plexichat_home` |
| `BACKUP_INCLUDE_MEDIA` | `true` | Include `rustfs_data` |
| `BACKUP_SECONDARY_REPO` | empty | Optional off-site repository |
| `BACKUP_SECONDARY_PASSWORD` | empty | Password for the secondary repository |
| `BACKUP_SUCCESS_HOOK` | empty | Command after a successful backup |
| `BACKUP_FAILURE_HOOK` | empty | Command after a failed backup |

### Search

| Variable | Default | Notes |
| --- | --- | --- |
| `SEARCH_BACKEND` | `sqlite_fts5` | Accepted: `sqlite_fts5`, `sqlite`, `postgres`, `meilisearch`, `elasticsearch`, `es`; `sqlite` and `es` are aliases. Invalid values are logged and ignored |
| `SEARCH_ENABLED` | `true` (built-in) | Boolean override |
| `SEARCH_RESULT_LIMIT` | `100` | Loader accepts `1`–`1000` |
| `SEARCH_BATCH_SIZE` | `100` | Loader accepts `1`–`1000` |
| `SEARCH_WRITE_TIME_INDEXING` | `true` | Boolean override |
| `SEARCH_MEILISEARCH_HOST` / `MEILISEARCH_HOST` | `http://meilisearch:7700` | Meilisearch endpoint |
| `SEARCH_MEILISEARCH_API_KEY` / `MEILISEARCH_API_KEY` | empty | Meilisearch master key |
| `SEARCH_ELASTICSEARCH_HOSTS` / `ELASTICSEARCH_HOSTS` | `http://elasticsearch:9200` | Comma-separated Elasticsearch hosts |
| `MEILISEARCH_MEM_LIMIT` | `512M` | Container memory ceiling |
| `ES_MEM_LIMIT` | `2G` | Container memory ceiling |
| `ES_JAVA_OPTS` | `-Xms512m -Xmx512m` | Elasticsearch JVM options |

The default `sqlite_fts5` backend needs no extra container. `.env.example`
notes that the server falls back to Postgres when an external indexer is
unreachable, so a misconfigured `SEARCH_BACKEND` does not prevent startup.
See [Search configuration](../configuration/config-search.md).

### ClamAV scanning

| Variable | Default | Notes |
| --- | --- | --- |
| `SCANNER_ENABLED` | `true` in Compose | Backend `environment:` sets it to `"true"`; the built-in `media.scanner_enabled` is `false` without the override |
| `SCANNER_HOST` | `clamav` | Service name on the internal network |
| `SCANNER_PORT` | `3310` | Loader accepts `1`–`65535` |

Compose sets ClamAV's `StreamMaxLength`, `MaxScanSize` and `MaxFileSize` to
`600M`. The `clamav-unofficial-sigs` sidecar updates signatures every two hours
into the shared `clamav_db` volume.

### Email

| Variable | Default | Notes |
| --- | --- | --- |
| `PLEXICHAT_SMTP_HOST` | `smtp.example.com` (example); `localhost` (built-in) | SMTP hostname |
| `PLEXICHAT_SMTP_PORT` | `587` | SMTP port |
| `PLEXICHAT_SMTP_USER` | `noreply@example.com` (example) | SMTP username |
| `PLEXICHAT_SMTP_PASSWORD` | empty | Compose interpolates this one into the backend `environment:` |
| `PLEXICHAT_SMTP_USE_TLS` | `true` | Use TLS for SMTP |

The config loader shown above does not map the `PLEXICHAT_SMTP_*` names into
the config tree: the built-in `email` section of `config_defaults.py` holds
`smtp_host: localhost`, `smtp_port: 587`, `smtp_user: ""`,
`from_email: noreply@plexichat.internal` and `use_tls: true`. Set SMTP values
in the mounted config file if you need to change the backend's `email`
section; do not assume an `.env` line alone is applied.

### Encryption keys

| Variable | Default | Notes |
| --- | --- | --- |
| `PLEXICHAT_SYSTEM_KEY` | auto-generated by bootstrap | System encryption key — keep secret |
| `PLEXICHAT_MESSAGE_KEY` | auto-generated by bootstrap | Message encryption key — keep secret |
| `PLEXICHAT_MEDIA_KEY` | auto-generated by bootstrap | Media encryption key — keep secret |

`.env.example` marks these as `auto-generated-keep-secure`. The password
pepper needs no variable: it is generated once via CSRNG, kept KEK-encrypted
in the system keyring, and rotated by adding an id under
`encryption.password_pepper` in the config file. For HSM-backed peppers,
`PLEXICHAT_HSM_PIN` is preferred over a plaintext `pin` in config.

### Backend runtime and client

| Variable | Default | Notes |
| --- | --- | --- |
| `PLEXICHAT_CONFIG` | `/app/config/docker-config.yaml` | Hardcoded in Compose |
| `PLEXICHAT_PUBLIC_SERVER_URL` | `http://localhost:8000` | Public backend URL |
| `NO_STRICT_CONFIG` | `false` (hardcoded in Compose) | Strict validation; `.env.example` recommends `false` for production |
| `BACKEND_REPLICAS` | `1` | Pool-budget hint: the backend divides its fleet-wide PostgreSQL connection budget (Compose notes 90 by default) by this number. Set it to your replica count when scaling |
| `BACKEND_SWARM_REPLICAS` | `1` | Swarm-only replica count; plain `compose up` uses `--scale` instead |
| `CI_REGISTRY_INSECURE` | `false` | Registry TLS opt-in |
| `PLEXICHAT_CONNECT_SRC` | `'self'` | Rendered into the client CSP `connect-src`; list every origin `config.js` points `serverUrl` at |

### Logging and monitoring

| Variable | Default | Notes |
| --- | --- | --- |
| `LOG_LEVEL` | `INFO` (example); `DEBUG` (built-in) | Loader uppercases the value |
| `MONITORING_ENABLED` | `true` | Boolean override |
| `MONITORING_METRICS_ENABLED` | `true` | Boolean override |
| `MONITORING_LOG_INTERVAL` | `300` | Seconds between metric log entries |

Alert thresholds (float or integer values applied to
`monitoring.alert_thresholds`):

| Variable | Default |
| --- | --- |
| `MONITORING_ALERT_CPU_THRESHOLD` | `80` |
| `MONITORING_ALERT_MEMORY_THRESHOLD` | `85` |
| `MONITORING_ALERT_DB_POOL_THRESHOLD` | `75` |
| `MONITORING_ALERT_QUERY_TIME_MS` | `5000` |
| `MONITORING_ALERT_DB_ERRORS_PER_MINUTE` | `10` |
| `MONITORING_ALERT_API_RESPONSE_TIME_MS` | `2000` |
| `MONITORING_ALERT_ERROR_RATE_PERCENT` | `5` |
| `MONITORING_ALERT_ACTIVE_CONNECTIONS` | `1000` |

### AI moderation (optional)

| Variable | Default | Notes |
| --- | --- | --- |
| `SHIELDSTRAL_MODEL` | `Shieldstral-1.0-3B-Q4_K_M.gguf` | Model file |
| `SHIELDSTRAL_MMPROJ` | `mmproj-Shieldstral-1.0-3b-BF16.gguf` | Vision projector |
| `SHIELDSTRAL_CONTEXT` | `4096` | Context size |
| `SHIELDSTRAL_GPU_LAYERS` | `0` | CPU-only by default; a GPU override sets `99` |
| `SHIELDSTRAL_MEM_LIMIT` | `6G` | Container memory ceiling |
| `LLAMA_IMAGE` | `ghcr.io/ggml-org/llama.cpp:server-b12464@sha256:…` | Compose default; the older `server-b10614` tag no longer resolves |

Start it with `docker compose --profile ai up -d`. The Compose header documents
that deploy tooling detects `nvidia-container-toolkit`, writes a
`docker-compose.gpu.yml` override, and wires `automod.ai.shieldstral` into the
backend config; no message content leaves the host because inference runs
locally through llama.cpp.

### Resource limits

Compose applies per-container ceilings; raise or lower them to fit the host.
These are per replica, so a host running N backends needs roughly N times the
backend allocation plus the fixed services.

| Service | CPU variable (default) | Memory variable (default) |
| --- | --- | --- |
| `db` | `DB_CPU_LIMIT` (`2`) | `DB_MEM_LIMIT` (`2G`) |
| `valkey` | `VALKEY_CPU_LIMIT` (`1`) | `VALKEY_MEM_LIMIT` (`2G`) |
| `rustfs` | `RUSTFS_CPU_LIMIT` (`2`) | `RUSTFS_MEM_LIMIT` (`2G`) |
| `clamav` | `CLAMAV_CPU_LIMIT` (`2`) | `CLAMAV_MEM_LIMIT` (`4G`) |
| `clamav-unofficial-sigs` | `CLAMAV_SIGS_CPU_LIMIT` (`1`) | `CLAMAV_SIGS_MEM_LIMIT` (`1G`) |
| `backend` | `BACKEND_CPU_LIMIT` (`2`) | `BACKEND_MEM_LIMIT` (`2G`) |
| `client` | `CLIENT_CPU_LIMIT` (`1`) | `CLIENT_MEM_LIMIT` (`512M`) |
| `backup` | `BACKUP_CPU_LIMIT` (`1`) | `BACKUP_MEM_LIMIT` (`2G`) |
| `shieldstral` | `SHIELDSTRAL_CPU_LIMIT` (`4`) | `SHIELDSTRAL_MEM_LIMIT` (`6G`) |
| `meilisearch` | `MEILISEARCH_CPU_LIMIT` (`1`) | `MEILISEARCH_MEM_LIMIT` (`512M`) |
| `elasticsearch` | `ES_CPU_LIMIT` (`2`) | `ES_MEM_LIMIT` (`2G`) |

Backend reservations default to `BACKEND_CPU_RESERVATION=0.5` and
`BACKEND_MEM_RESERVATION=512M`.

## Compose profiles

`docker/docker-compose.yml` uses feature profiles, not `dev` or `prod` profiles.

| Invocation | Additional services |
| --- | --- |
| `docker compose up -d` (no profile) | Core stack: `db`, `valkey`, `rustfs` (with `rustfs-perms`/`rustfs-init`), `cert-init`, `clamav` (with `clamav-unofficial-sigs`), `backend`, `client`, `backup`. Search uses embedded `sqlite_fts5` |
| `--profile ai` | Also starts `shieldstral` (llama.cpp moderation) |
| `--profile search` or `--profile search-meilisearch` | Also starts `meilisearch` (`getmeili/meilisearch:v1.15`, digest-pinned) |
| `--profile search-elastic` | Also starts `elasticsearch` (`docker.elastic.co/elasticsearch/elasticsearch:8.19.0`, digest-pinned) |

To use an external search backend, set `SEARCH_BACKEND` accordingly and start
the matching profile:

```bash
# .env
SEARCH_BACKEND=meilisearch
MEILISEARCH_API_KEY=replace-with-a-master-key
```

```bash
docker compose --profile search-meilisearch up -d
```

## Precedence in practice

Suppose `DB_POOL_MAX_CONNECTIONS` is set in three places:

```bash
# .env — passed to the container through env_file
DB_POOL_MAX_CONNECTIONS=25
```

```yaml
# docker/docker-compose.yml — overrides env_file for this container
services:
  backend:
    environment:
      DB_POOL_MAX_CONNECTIONS: 30
```

```bash
# Host shell — only affects ${...} interpolation in the Compose file
export DB_POOL_MAX_CONNECTIONS=40
```

The backend process sees **30**: the `environment:` block overrides `env_file`.
The shell export does not change this value because the backend's pool setting
is not interpolated from `${DB_POOL_MAX_CONNECTIONS}` anywhere in Compose.
Where a Compose entry *is* interpolated — for example
`BACKEND_REPLICAS: ${BACKEND_REPLICAS:-1}` — a shell export does take effect.
Inside the process, whatever value arrives is applied over the config file and
then the built-in defaults.

## Common configurations

High-concurrency production:

```bash
POSTGRES_PASSWORD=strong-unique-value
VALKEY_PASSWORD=strong-unique-value
S3_ACCESS_KEY=random-access-key
S3_SECRET_KEY=random-secret-key
BACKUP_RESTIC_PASSWORD=strong-unique-value

DB_POOL_MIN_CONNECTIONS=20
DB_POOL_MAX_CONNECTIONS=100
VALKEY_CONNECTION_POOL=100
BACKEND_REPLICAS=4

LOG_LEVEL=INFO
MONITORING_ALERT_ACTIVE_CONNECTIONS=5000
```

Low-resource development:

```bash
DB_POOL_MIN_CONNECTIONS=2
DB_POOL_MAX_CONNECTIONS=10
VALKEY_CONNECTION_POOL=10
LOG_LEVEL=DEBUG
```

When scaling the backend, remember to remove the `backend` `ports` mappings
(host `8000/TCP` and `30000-30100/UDP` can only bind one container) and rely on
the client Nginx at `:443`. See [Production setup](production-setup.md).

## Verify the applied configuration

```bash
# Render the Compose file after .env and shell interpolation
docker compose config

# Inspect the environment actually delivered to the backend
docker compose exec backend env | grep -E 'POSTGRES|DB_POOL|VALKEY|SEARCH'

# Inspect the effective config file the server wrote on startup
docker compose exec backend cat /app/config/docker-config.yaml

# Check service health and dependency state
docker compose ps
```

If a value is missing, check the three layers in order: the `environment:`
block, then `.env` (passed via `env_file`), then the built-in defaults. For
startup and dependency failures, see [Troubleshooting](troubleshooting.md).

## Related documentation

- [Docker deployment](index.md) — services, ports and volumes
- [Quick start](quick-start.md) — first run
- [Connection pooling](connection-pooling.md) — pool tuning
- [Health checks](healthchecks.md) — readiness and liveness probes
- [Architecture](architecture.md) — service topology
- [Production setup](production-setup.md) — hardening and scaling
- [Development workflow](development-workflow.md) — local development
- [Deployment overview](../overview.md) — wider deployment context
- [Database configuration](../configuration/config-database.md),
  [Valkey configuration](../configuration/config-valkey.md) and
  [Search configuration](../configuration/config-search.md) — per-subsystem detail
