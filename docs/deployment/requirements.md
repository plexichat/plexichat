# System requirements

This page states what Plexichat needs in order to run, and shows *where each number comes from*. The authoritative inputs are the committed deployment artifacts — `docker/Dockerfile`, `docker/docker-compose.yml`, `requirements/base.in` / `requirements/base.txt`, `docker/README.md`, and `src/config_defaults.py` — plus the route modules that serve the monitoring endpoints. Where an older guide disagreed with those files, this page follows the files.

## Reference stack (what Compose actually pins)

A default `docker compose up` (no optional profiles) is the reference production stack. Third-party images are pinned to concrete tags **and** digests in `docker/docker-compose.yml`; the two first-party runtime images require you to supply explicit release tags.

| Service | Image pin in `docker/docker-compose.yml` | Role |
|---|---|---|
| `db` | `postgres:18-alpine@sha256:b6972e11…` | Primary database |
| `valkey` | `valkey/valkey:9.1.1-alpine@sha256:15568b9c…` | Cache, sessions, rate limits, cross-worker events |
| `rustfs` | `rustfs/rustfs:1.0.0@sha256:8cc98017…` | S3-compatible object storage for media |
| `rustfs-init` | `rustfs/rc:v0.1.30@sha256:1296510e…` | One-shot bucket creation |
| `clamav` | `clamav/clamav:1.5.4@sha256:7054e3f3…` | Malware scanning (`clamd` on TCP 3310) |
| `clamav-unofficial-sigs` | `ghcr.io/extremeshok/clamav-unofficial-sigs:8.0.0@sha256:7503b665…` | Signature updater |
| `backend` | `<registry>/backend:${BACKEND_VERSION}` | FastAPI server and WebSocket gateway |
| `client` | `<registry>/nginx:${CLIENT_VERSION}` | Static client and reverse proxy |
| `backup` | `<registry>/backup:${BACKEND_VERSION}` | Scheduled `restic` backups |

Optional, profile-gated services:

| Profile | Service | Image pin | Purpose |
|---|---|---|---|
| `ai` | `shieldstral` | `ghcr.io/ggml-org/llama.cpp:server-b12464@sha256:5b43086e…` | Local safety classifier via llama.cpp's OpenAI-compatible API |
| `search-meilisearch` | `meilisearch` | `getmeili/meilisearch:v1.15@sha256:fe500cf9…` | Typo-tolerant search |
| `search-elastic` | `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.19.0@sha256:e1e66bfa…` | Full-text search at scale |

Supply-chain rules are documented at the top of `docker/docker-compose.yml` and apply before you start anything:

- `BACKEND_VERSION` and `CLIENT_VERSION` are required and must be explicit release tags or digest refs. `latest` and `dev` are refused unless `ALLOW_UNPINNED_IMAGES=1` is set for audited, non-production use.
- The private registry is the default trust domain. Docker Hub fallback needs `ALLOW_DOCKERHUB_FALLBACK=1`, and fetching the Compose file from the `dev` branch needs `ALLOW_DEV_COMPOSE=1`.
- Prefer digest-pinned refs and keep `docker/image-digests.lock.json` and the SBOM artifacts current (`.ci/tooling/generate_sbom.py`).

See [Docker configuration](docker/configuration.md) and [Docker architecture](docker/architecture.md).

## Software prerequisites

- **Python / base image.** The backend image is `FROM python:3.14.8-slim-trixie` (`docker/Dockerfile`), and the README states Python `3.14.8`. `requirements/base.in` is compiled with `--python-version 3.14`. Use that interpreter series for a native install; the pinned wheels in `requirements/base.txt` are built against it.
- **Compose v2.** `docker/docker-compose.yml` uses the top-level `name:` key and `depends_on` conditions (`service_healthy`, `service_completed_successfully`), which require Compose v2.
- **System packages in the image.** `docker/Dockerfile` installs `build-essential`, `git`, `ffmpeg`, `libpq-dev`, `libopus-dev`, `libsrtp2-dev`, `libvpx-dev`, `libbrotli1`, and `curl`, then purges the compiler toolchain and `*-dev` headers after installing hashed wheels. The runtime shared libraries `libpq5`, `libopus0`, `libsrtp2-1`, and `libvpx9` are deliberately kept.
- **Why those packages.** `requirements/base.in` documents `ffmpeg`/`ffprobe` for video metadata extraction (without `ffprobe`, uploads still work but no metadata is extracted) and `opus`, `srtp`, and `vpx` for the `aiortc` WebRTC codecs.
- **Optional hardware crypto.** `requirements/base.in` lists `pkcs11` (preferred) or `PyKCS11` for HSMs and `tpm2-pytss` for TPM 2.0; without them the vault falls back to environment or machine-local keys. `src/config_defaults.py` ships `hsm.enabled: false` (SoftHSM library path) and a `tpm` section, with `PLEXICHAT_HSM_PIN` as the preferred PIN source.

## Hardware sizing

Every `deploy.resources.limits` entry in `docker/docker-compose.yml` is **per replica**, not for the whole fleet. These are the committed ceilings:

| Component | CPU limit | Memory limit | Profile |
|---|---|---|---|
| `db` (PostgreSQL 18) | 2 | 2G | default |
| `valkey` | 1 | 2G | default |
| `rustfs` | 2 | 2G | default |
| `clamav` | 2 | 4G | default |
| `clamav-unofficial-sigs` | 1 | 1G | default |
| `backend` | 2 | 2G | default |
| `client` (nginx) | 1 | 512M | default |
| `backup` | 1 | 2G | default |
| `shieldstral` | 4 | 6G | `ai` |
| `meilisearch` | 1 | 512M | `search-meilisearch` |
| `elasticsearch` | 2 | 2G | `search-elastic` |

The default profile therefore sums to **12 vCPU and 15.5 GB of memory ceilings**; size the host for those ceilings plus OS headroom, not for an idealized idle figure. ClamAV is the largest single line item: `docker/README.md` records roughly **1.2 GB** of signatures at rest and **2.4 GB** during a reload, which is why its ceiling is 4 GB. Search is cheap by default — `docker/README.md` budgets ~0 extra memory for the embedded SQLite FTS5 / Postgres `tsvector` backend, ~150 MB for Meilisearch, and ~1 GB for Elasticsearch. `src/config_defaults.py` sets `search.backend: sqlite_fts5`, and `docker/docker-compose.yml` sets `SEARCH_BACKEND=${SEARCH_BACKEND:-sqlite_fts5}`.

**Scaling out.** `docker/docker-compose.yml` documents `docker compose up --scale backend=4`. You must also set `BACKEND_REPLICAS=N`: each backend divides the fleet-wide PostgreSQL connection budget (90 by default) by that value, and leaving it at 1 while running four replicas exhausts Postgres. Above one replica, comment out the backend's host port mappings — 8000/TCP and 30000–30100/UDP can only bind from one container — and let the `client` nginx proxy at :443 load-balance to `backend:8000`. Valkey is **required** with more than one worker: cross-worker event dispatch uses pub/sub on `plexichat:events:cross_worker`, and sessions, rate limits, and Snowflake IDs are also Valkey-backed. Bootstrap a fresh stack once with a single backend before scaling, because the first start persists `config/docker-config.yaml` and generates `media.signing_key`.

## Database, cache, and object storage

- **PostgreSQL.** Compose pins `postgres:18-alpine`. For native installs, `src/config_defaults.py` defaults `database.type` to `sqlite`, with PostgreSQL host `${POSTGRES_HOST:-localhost}` and port `5432`. The driver is `pg8000` (`requirements/base.in`), speaking DB-API 2.0 with `format` paramstyle; pooling is in-tree via `src/core/database/engines/pool.py`, not SQLAlchemy's runtime pool. Compose mounts `postgres_data` at `/var/lib/postgresql` (the parent), because `postgres:18` hard-errors when `/var/lib/postgresql/data` is itself the mount point. See [Database configuration](configuration/config-database.md).
- **Valkey.** Compose pins `valkey/valkey:9.1.1-alpine` and starts it with `--appendonly yes --requirepass …`, so AOF persistence and authentication are on by default; native defaults are host `${VALKEY_HOST:-localhost}` and port `6379`. Two GLIDE packages ship on purpose — async `valkey-glide` and sync `valkey-glide-sync` — because one handle cannot serve both the event loop and off-loop call sites (`requirements/base.in`). See [Valkey configuration](configuration/config-valkey.md).
- **Object storage.** Optional. Compose runs RustFS 1.0.0 (S3 API on 9000, console on 9001, exposed internally rather than published) and a one-shot `rustfs-init` job that creates the bucket. Browser media access goes through the authenticated backend attachment route; `RUSTFS_CORS_ALLOWED_ORIGINS` defaults to empty. See [Media configuration](configuration/config-media.md).
- **Search.** Default is embedded; optional profiles and their memory costs are listed above. See [Search configuration](configuration/config-search.md).

## Network and ports

| Port | Scope | Listener |
|---|---|---|
| 80/TCP, 443/TCP | published by `client` | Static client, TLS, and reverse proxy |
| 8000/TCP | published by `backend` (single instance) | REST under `/api/v1`, gateway at `/gateway` |
| 30000–30100/UDP | published by `backend` | WebRTC media; also `EXPOSE`d in `docker/Dockerfile` |
| 5432/TCP | default in `src/config_defaults.py`, internal in Compose | PostgreSQL |
| 6379/TCP | default in `src/config_defaults.py`, internal in Compose | Valkey |
| 3310/TCP | `expose`d by `clamav` | ClamAV scanning |
| 9000/9001 | `expose`d by `rustfs` | S3 API / console |
| 8080 | `expose`d by `shieldstral` (`ai` profile) | llama.cpp OpenAI-compatible API |
| 7700, 9200 | `expose`d by search profiles | Meilisearch / Elasticsearch |

REST routes are mounted at `config.api_prefix` — `/api/v1` by default (`src/api/app.py`, `src/config_defaults.py`). The WebSocket gateway is a separate router mounted at the **root** `/gateway`, without the API prefix (`src/api/app.py`). Reverse proxies must allow WebSocket upgrades. The voice SFU defaults in `src/config_defaults.py` are `mediasoup_url: https://localhost:4443` and `janus_url: http://localhost:8088/janus`; a Janus Compose file is provided at `docker/janus/docker-compose.janus.yml`. See [Voice configuration](configuration/config-voice.md), [WebSocket configuration](configuration/config-websocket.md), and the [gateway connection guide](../websocket/connection.md).

## Monitoring endpoints

All paths below are relative to `config.api_prefix` (`/api/v1` by default). A root-level `/health` alias is also registered in `src/api/app.py`.

| Endpoint | Implemented in | Behaviour |
|---|---|---|
| `GET /api/v1/ready` | `src/api/routes/health.py` | Static `{"status":"ready"}`, 200 as soon as the HTTP server is bound. No database, Valkey, or filesystem checks. `Cache-Control: no-store`. Used by the Compose `backend` healthcheck and the `docker/Dockerfile` `HEALTHCHECK`. |
| `GET /api/v1/health` | `src/api/routes/health.py` | Returns `status: healthy`, `version`, and advisory `events_metrics`, `is_queue_recreate_pending`, and `cross_worker_listener` fields; 500 on failure. |
| `GET /api/v1/status` | `src/api/routes/version.py` | Operational state, version, `uptime_seconds`, and maintenance fields. Its docstring recommends polling every 60s normally and 5s when the state is not running. |
| `GET /api/v1/version` | `src/api/routes/version.py` | Server version, minimum supported client version, and `api_version: "v1"`. |
| `GET /health` | `src/api/app.py` | Root alias that proxies the detailed health handler. |

Run these against a single-instance stack:

```bash
docker compose ps
docker compose logs -f backend

curl -fsS http://localhost:8000/api/v1/ready
curl -fsS http://localhost:8000/api/v1/health
curl -fsS http://localhost:8000/api/v1/status
curl -fsS http://localhost:8000/api/v1/version

# WebSocket gateway (wscat or any WebSocket client)
wscat -c ws://localhost:8000/gateway
```

See [Docker health checks](docker/healthchecks.md) and the [system routes reference](../api/system.md).

## Development requirements

- Native development needs no external database: `src/config_defaults.py` defaults `database.type` to `sqlite`. Runtime pins live in `requirements/base.in` / `requirements/base.txt`; test and developer tooling is kept separate in `requirements/dev.in` / `requirements/dev.txt` so it never ships in the runtime image (`requirements/base.in` header). Tests are driven by `pyproject.toml` (`[tool.pytest.ini_options]`) and `src/tests/conftest.py`.
- Docker Compose is the primary deployment method; use Compose v2 as noted above. See [Docker quick start](docker/quick-start.md) and the [development workflow](docker/development-workflow.md).
- Client unit tests and linting are invoked from the root `Makefile` against the sibling `../plexichat-client` checkout (`npm run test:unit`, `npm run lint`). They are not required to run the server.
- **Runtime paths.** `src/runtime_paths.py` resolves config, data, state, cache, and logs through the XDG directories on Linux (`$XDG_CONFIG_HOME/plexichat`, `$XDG_DATA_HOME/plexichat`), with `PLEXICHAT_CONFIG_DIR` / `PLEXICHAT_DATA_DIR` overrides. An existing `~/.plexichat` is preserved for upgrades but emits a one-time deprecation warning. The container instead uses `/home/plexichat/.plexichat` via the `plexichat_home` volume, owned by UID 10001; it must not live under `/root`, which the unprivileged user cannot traverse.

## Security baseline

- The backend process runs as a dedicated non-root user (`useradd --uid 10001`, `USER plexichat` in `docker/Dockerfile`) and every Compose service sets `no-new-privileges: true`; the backend additionally uses `cap_drop: ALL`.
- All services except the perimeter `client` nginx read a shared `.env`. Create it with `umask 077`, keep it `chmod 600`, and never commit it; the `client` container deliberately receives no secrets (`docker/docker-compose.yml` header).
- Encryption at rest can use `PLEXICHAT_SYSTEM_KEY` or hardware-backed KEK options (HSM/TPM deps in `requirements/base.in`, `hsm`/`tpm` sections in `src/config_defaults.py`).
- See the [hardened deployment profile](hardened.md), [security best practices](../security.md), and [admin hardening](../admin-hardening.md).

## See also

- [Deployment overview](overview.md) and [getting started](getting-started.md)
- [Docker deployment](docker/index.md), [production setup](docker/production-setup.md), and [troubleshooting](docker/troubleshooting.md)
- [Versioning and updates](versioning.md)
- [Configuration overview](../configuration.md) and [default configuration reference](../default-config.md)
- [Performance tuning](../performance.md), [rate limiting configuration](configuration/config-rate-limiting.md), and the [admin panel guide](../admin/index.md)
