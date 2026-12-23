# Deployment overview

Plexichat is a real-time messaging server with a FastAPI REST API and a WebSocket gateway. This page is the entry point for deployment: it summarises the supported deployment modes, the runtime architecture, prerequisites, network ports, persistent storage, scaling, and TLS/reverse-proxy options. Every deployment mode shares the same stateless backend and shared data services described below.

For the full table of contents, start at the [deployment index](index.md).

## Deployment modes

| Mode | When to use | Details |
|---|---|---|
| **Standalone deploy scripts** (recommended for a quick production install) | You want credentials, config, and images provisioned without cloning the repository | [Getting started](getting-started.md) |
| **Docker Compose from a clone** (recommended for production and development) | You want the canonical stack and full control over configuration | [Docker deployment](docker/index.md), [Quick start](docker/quick-start.md) |
| **Native / from source** | Small installs, development, and debugging | [Getting started](getting-started.md#run-from-source) |
| **VM, cloud, or orchestrator** | You manage the host or run the services under Swarm, Kubernetes, or Nomad | [System requirements](requirements.md#hardware-sizing) |

All modes run the same server image behaviour: the backend is stateless, and durable state lives in PostgreSQL, Valkey, and S3-compatible object storage. Choose the mode that fits your operations; you can move between them without changing application data.

## Architecture

The containerized stack has three logical tiers. The edge terminates TLS and serves the web client, the application tier runs the FastAPI backend, and the data tier is reachable only on the internal Docker network. Optional profile-gated services add local AI moderation and external search indexes.

```mermaid
flowchart TB
    classDef edge fill:#1f2937,stroke:#9ca3af,color:#f9fafb
    classDef app fill:#0b3d91,stroke:#60a5fa,color:#f9fafb
    classDef data fill:#14532d,stroke:#4ade80,color:#f9fafb
    classDef extra fill:#581c87,stroke:#c084fc,color:#f9fafb

    Browser["End-user browser"]:::edge

    subgraph Edge["Edge tier"]
        Nginx["client (Nginx)<br/>TLS termination<br/>80 / 443<br/>static Vite assets"]:::edge
    end

    subgraph App["Application tier"]
        API["backend (FastAPI / Uvicorn)<br/>Python 3.14<br/>REST /api/v1<br/>WebSocket /gateway<br/>8000/TCP, 30000-30100/UDP"]:::app
    end

    subgraph Data["Data tier (internal network only)"]
        PG[("PostgreSQL 18<br/>postgres:18-alpine")]:::data
        RD[("Valkey 9.1.1<br/>cache, sessions,<br/>cross-worker events")]:::data
        S3[("RustFS 1.0.0<br/>S3-compatible media")]:::data
        AV["ClamAV 1.5.4<br/>upload scanner<br/>TCP 3310"]:::data
    end

    subgraph Optional["Optional, profile-gated"]
        AI["Shieldstral<br/>local AI moderation<br/>(profile ai)"]:::extra
        SR["Meilisearch / Elasticsearch<br/>(search profiles)"]:::extra
    end

    Browser -->|HTTPS 443| Nginx
    Nginx -->|/api/, /gateway, /docs, /admin → backend:8000| API
    Browser -.->|WSS /gateway| Nginx
    API -->|in-tree pool (src/core/database/engines/pool.py)| PG
    API -->|cache, sessions, presence, pub/sub| RD
    API -->|presigned URLs / media| S3
    API -->|scan uploads| AV
    API -.->|moderation| AI
    API -.->|index / query| SR
    Browser -.->|voice media via SFU| API
```

The authoritative service list, dependency order, and data flows are in the [Docker architecture](docker/architecture.md) guide.

### Components

| Component | Role | Source of truth |
|---|---|---|
| `client` | Nginx serving the Vite-built web client and terminating TLS; reverse-proxies `/api/`, `/gateway`, `/docs`, `/openapi.json`, `/redoc`, and `/admin` to `backend:8000` | `plexichat-client` image; `docker/docker-compose.yml` |
| `backend` | FastAPI application (Python 3.14, Uvicorn) serving the REST API and WebSocket gateway; runs as non-root UID 10001 | `docker/Dockerfile`, `docker/docker-compose.yml` |
| `db` | PostgreSQL 18 (`postgres:18-alpine`) for users, messages, servers, and metadata | `docker/docker-compose.yml`, [Database configuration](configuration/config-database.md) |
| `valkey` | Valkey 9.1.1 (`valkey/valkey:9.1.1-alpine`) for caching, sessions, rate limits, presence, and cross-worker events | [Valkey configuration](configuration/config-valkey.md) |
| `rustfs` | RustFS 1.0.0 S3-compatible object storage for media, with a one-shot `rustfs-init` bucket job | [Media configuration](configuration/config-media.md) |
| `clamav` | ClamAV 1.5.4 malware scanner on internal TCP 3310, with the `clamav-unofficial-sigs` updater | `docker/docker-compose.yml` |
| `backup` | restic snapshots of PostgreSQL, the application home, and media, scheduled by supercronic | [Disaster recovery](disaster-recovery.md) |
| Optional | `shieldstral` (AI profile), `meilisearch` / `elasticsearch` (search profiles) | [Docker configuration](docker/configuration.md), [Voice configuration](configuration/config-voice.md) |

The shared Python helpers in `src/utils/common_utils/` are used by the server only; the web client is a separate repository.

## Prerequisites

Install the following before deployment. For a complete list, see [System requirements](requirements.md).

- **Python 3.14.8** for the server. The image uses `python:3.14.8-slim-trixie` (`docker/Dockerfile:1`); older 3.11/3.13 interpreters are not supported.
- **Git 2.20+** and **pip 21+** if you install from source.
- **PostgreSQL 18** for production (`postgres:18-alpine` in Compose), with `pg_trgm` and `uuid-ossp`. SQLite is supported for development only.
- **Valkey 9.1** for production and for any multi-worker deployment (`valkey/valkey:9.1.1-alpine` in Compose). Valkey is optional for a single-server development install.
- **Docker 20.10+** and **Docker Compose 2.0+** for the containerized stack.
- **Node.js 22** only when running the web client end-to-end tests with Playwright (the client repo's `Dockerfile` and CI use the Node 22 line).
- Native libraries for the backend wheels: `libpq-dev`, `libopus-dev`, `libsrtp2-dev`, `libvpx-dev`, and `ffmpeg` (the same set the Docker image installs).

In production keep `NO_STRICT_CONFIG=false` and `application.environment: production`; placeholder or default security keys and passwords abort production boot. See [Security hardening](hardened.md#8-fail-closed-behavior-you-can-rely-on).

## Network ports

Only the edge (Nginx) and the backend publish host ports by default. All other services are reachable by service name on the internal `plexichat_default` bridge network.

| Service | Host port | Container port | Purpose |
|---|---|---|---|
| `client` (Nginx) | 80 | 80 | Web client; redirects to HTTPS |
| `client` (Nginx) | 443 | 443 | Web client with TLS; API and gateway proxy |
| `backend` | 8000 | 8000 | REST API, docs, and direct WebSocket gateway |
| `backend` | 30000–30100/UDP | 30000–30100/UDP | Voice media (`aiortc` default; an external SFU uses its own ports) |
| `db` | — | 5432 | PostgreSQL, internal `db:5432` |
| `valkey` | — | 6379 | Cache, internal `valkey:6379` |
| `rustfs` | — | 9000 / 9001 | S3 API and web console; exposed internally, not published |
| `clamav` | — | 3310 | Scanner daemon, internal `clamav:3310` |

Voice backends other than the built-in `aiortc` use their own signalling ports; see [Voice configuration](configuration/config-voice.md#network-configuration). When you scale the backend beyond one replica, remove the two `backend` `ports` mappings so host ports are not contested.

## Persistent storage and paths

Durable data lives in named Docker volumes, which survive container restarts and are removed only by `docker compose down -v`.

| Volume | Mounted at | Contents |
|---|---|---|
| `postgres_data` | `/var/lib/postgresql` | PostgreSQL cluster (the parent directory is mounted; PostgreSQL 18 rejects a mount directly on `/var/lib/postgresql/data`) |
| `valkey_data` | `/data` | Valkey append-only file (`--appendonly yes`) |
| `rustfs_data` | `/data` | Media objects and thumbnails |
| `plexichat_home` | `/home/plexichat/.plexichat` | Application state: config, keyrings, logs, and local media |
| `certs` | `/certs` (init), `/etc/nginx/certs` (client) | TLS certificates |
| `backup_repo` | `/repo` | restic repository |
| `clamav_db` | `/var/lib/clamav` | ClamAV signature database |
| `meilisearch_data`, `elasticsearch_data` | — | Search indexes, when a search profile is enabled |

Three host bind mounts are also part of the stack:

- `./config:/app/config` — writable. The backend persists configuration overrides to `config/docker-config.yaml` and generates `media.signing_key` there on first boot; a read-only mount fails startup.
- `./docker/runtime/client-config.js:/usr/share/nginx/html/config.js:ro` — rendered client runtime configuration.
- `./models/shieldstral:/models/shieldstral:ro` — local AI model files, used only with the `ai` profile.

Back up the volumes and the config/secret files together; losing the keyrings under `plexichat_home` makes encrypted data unrecoverable. See [Disaster recovery](disaster-recovery.md).

## Containerized quick start

Use the [standalone deploy scripts](getting-started.md) for a hands-off install: they generate a secure `.env`, `config/docker-config.yaml`, and `docker/runtime/client-config.js`, then download the images. No clone is required.

```bash
# Linux or macOS
curl -sSL https://plexichat.com/deploy.sh | bash

# Windows (PowerShell)
irm https://plexichat.com/deploy.ps1 | iex
```

The scripts are interactive by default; pass `--non-interactive` (`-NonInteractive` on Windows) to accept defaults. With Docker Compose, optional profiles can be enabled with `--profile ai` (local Shieldstral moderation) or `--profile search-meilisearch` / `--profile search-elastic` (external search); the deploy script enables local AI moderation with `--ai-automod` instead of a raw profile flag. See [Docker configuration](docker/configuration.md).

To run the canonical stack from a clone instead:

```bash
# 1. Create a secrets file from the example and fill in the required values.
umask 077
cp .env.example .env
chmod 600 .env

# 2. Start with pinned, immutable release tags (latest/dev are refused by default).
#    The Compose file lives in docker/, so select it explicitly.
BACKEND_VERSION=1.0.0a253 CLIENT_VERSION=1.0.0a154 \
  docker compose --project-directory . -f docker/docker-compose.yml up -d
```

`BACKEND_VERSION` and `CLIENT_VERSION` are required. The Compose file pins third-party images by digest and refuses floating tags unless explicitly overridden for audited, non-production use. See [Docker configuration](docker/configuration.md#environment-variable-reference) and [Versioning and updates](versioning.md).

Verify the deployment with the health endpoints:

```bash
curl -sf http://localhost:8000/api/v1/ready
curl -sf http://localhost:8000/api/v1/health
docker compose --project-directory . -f docker/docker-compose.yml ps
```

## Scaling and Valkey

The backend is stateless, so horizontal scaling is possible — but Valkey is required whenever more than one worker runs. It backs sessions, rate limiting, Snowflake IDs, and the cross-worker event channel `plexichat:events:cross_worker`, which forwards WebSocket events between replicas. Without Valkey, state is process-local and presence works on a single instance only. See [Valkey configuration](configuration/config-valkey.md) and [Connection pooling](docker/connection-pooling.md).

To scale the Compose stack:

```bash
# Bootstrap ONCE with a single backend first. The first start writes
# config/docker-config.yaml and generates media.signing_key; racing N
# replicas against an uninitialized config leaves replicas with
# different signing keys and broken signed media URLs.

# Then set the pool-budget hint and scale:
BACKEND_REPLICAS=4 docker compose --project-directory . -f docker/docker-compose.yml up --scale backend=4 -d
```

Key rules, all reflected in `docker/docker-compose.yml`:

- Set `BACKEND_REPLICAS=N` as well as `--scale backend=N`. The backend divides its fleet-wide PostgreSQL connection budget (90 by default) by this value; leaving it at 1 while running four replicas exhausts Postgres.
- Comment out the `backend` `ports` mappings (8000/TCP and 30000–30100/UDP bind only once per host) and rely on the `client` Nginx at `:443`, which load-balances to `backend:8000` over Docker DNS.
- `deploy.resources.limits` are **per replica**: budget roughly `N × backend CPU/memory` plus the fixed services.
- For Swarm, `BACKEND_SWARM_REPLICAS` controls `deploy.replicas`, and `update_config` rolls workers one at a time with `start-first`. Plain `docker compose up` ignores these and uses `--scale`.

For large deployments, use shared PostgreSQL, shared Valkey, and shared media storage (S3 or a shared filesystem), and keep WebRTC sessions sticky (`ip_hash`) at the load balancer. See [Production setup](docker/production-setup.md) and [System requirements](requirements.md#hardware-sizing).

## TLS and reverse proxy

The `client` Nginx container is the default edge: it serves the static client and terminates TLS. On first boot the one-shot `cert-init` container generates a self-signed certificate in the `certs` volume; **replace this with a CA-issued certificate before production**. The client waits for certificate generation to finish so it cannot crash-loop on first start.

Nginx proxies `/api/`, `/gateway`, `/docs`, `/openapi.json`, `/redoc`, and `/admin` to `backend:8000`, sets `client_max_body_size 10m` to match the backend limit, and forwards the WebSocket `Upgrade`/`Connection` headers with long read/send timeouts. When your API is on a different origin, set `PLEXICHAT_CONNECT_SRC` to that origin so the client's CSP `connect-src` allows it (the built-in default is `'self'`).

Two patterns are supported:

1. **TLS at the edge** (default and recommended). Keep the backend unpublishable to the internet and set `api.trusted_proxies` to your proxy addresses (`api.trust_x_forwarded_for` exists in the defaults but is not consumed by the committed code).
2. **TLS at the backend**. Set `tls.enabled: true` with `tls.cert_path` and `tls.key_path` if you terminate TLS in the application itself.

For a concrete, hardened baseline — real certificates, strict origins/CORS, an admin allowlist, required ClamAV scanning, least-privilege credentials, and audit settings — use the [hardened deployment profile](hardened.md) and its reference `hardened/nginx.hardened.conf`. Review [Security best practices](../security.md) as well.

## Startup warm-up

After the server starts listening, a background task initialises the modules behind the fan-out read paths (`auth`, `servers`, `messaging`, `search`, `features`, `media`, `admin`, `settings`, `presence`), primes several short-lived caches, generates the OpenAPI schema, and opens the first pooled database connection. The first request to those paths after a restart therefore does not pay for lazy initialisation and the first connection while a user waits on it.

The task is entirely best-effort and runs off the request path: a module that fails to warm is logged at debug level and skipped, and startup never fails because of it. The request path still initialises on demand exactly as before.

Two keys under `api` control it (see the [default configuration reference](../default-config.md)):

| Key | Default | Meaning |
|---|---|---|
| `api.warmup_enabled` | `true` | Run the warm-up at all. |
| `api.warmup_delay_seconds` | `2.0` | Seconds to wait after startup before warming; clamped to 0–30. |

A completed run logs one line at info level:

```
Startup warm-up completed in 12ms
```

If that line is absent after a restart, check the delay setting and whether `api.warmup_enabled` was disabled for this deployment.

## Health checks and verification

The API prefix is `/api/v1` by default, with a root-level `/health` alias. The following endpoints are available:

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/ready` | Readiness/liveness: returns 200 as soon as the server is listening. This is the endpoint used by the Docker and Dockerfile health checks. |
| `GET /api/v1/health` | Deep health: `status` and `version` plus advisory `events_metrics` and `cross_worker_listener` fields. |
| `GET /api/v1/status` | Operational state, version, uptime, and maintenance announcements. |
| `GET /api/v1/version` | Current server version and minimum supported client version. |

Interactive docs are at `/docs` (Swagger UI), `/redoc`, and `/openapi.json`; the WebSocket gateway is at `/gateway`. See [Health checks](docker/healthchecks.md) and the [deployment index](index.md#health-monitoring).

## Further reading

- [Getting started](getting-started.md) — step-by-step production install
- [System requirements](requirements.md) — hardware, software, and scaling guidance
- [Docker deployment](docker/index.md) — containerized stack, configuration, and operations
- [Docker architecture](docker/architecture.md) — networks, services, and data flows
- [Hardened deployment profile](hardened.md) — production security baseline
- [Configuration overview](../configuration.md) and [Default configuration reference](../default-config.md) — all settings and defaults
- [Disaster recovery](disaster-recovery.md) and [Versioning and updates](versioning.md) — backups and upgrades
