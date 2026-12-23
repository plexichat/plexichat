# Getting started with deployment

Plexichat is a FastAPI application that serves a REST API, a WebSocket gateway, and the web client. This guide takes you from a fresh host to a verified, running server. The recommended production path is Docker Compose using the canonical `docker/docker-compose.yml`; a from-source install is covered for small deployments and development.

For the bigger picture, read the [deployment overview](overview.md), the [system requirements](requirements.md), or browse the [deployment index](index.md).

## Contents

- [Choose a deployment mode](#choose-a-deployment-mode)
- [Prerequisites](#prerequisites)
- [Docker Compose deployment](#docker-compose-deployment)
- [First boot](#first-boot)
- [Verify the deployment](#verify-the-deployment)
- [Health checks](#health-checks)
- [Configuration and file paths](#configuration-and-file-paths)
- [Valkey and scaling](#valkey-and-scaling)
- [Security basics](#security-basics)
- [Backups](#backups)
- [Run from source](#run-from-source)
- [Troubleshooting](#troubleshooting)
- [Related documentation](#related-documentation)

## Choose a deployment mode

| Mode | When to use | Details |
| --- | --- | --- |
| Standalone deploy scripts | You want credentials, config, and images provisioned without cloning the repository | [Containerized quick start](overview.md) |
| Docker Compose from a clone | Production and development where you want the canonical stack and full control | [Docker deployment](docker/index.md), [Quick start](docker/quick-start.md) |
| Native / from source | Small installs, development, debugging | [Run from source](#run-from-source) |
| VM, cloud, or orchestrator | You manage the host or run the services under Swarm, Kubernetes, or Nomad | [Virtualization guidelines](requirements.md) |

Every mode runs the same server: the backend is stateless, and durable state lives in PostgreSQL, Valkey, and S3-compatible object storage. You can move between modes without changing application data.

## Prerequisites

- **Docker 20.10+** and **Docker Compose 2.0+** for the containerized stack. Check with `docker --version` and `docker compose version`.
- **Memory and disk**: the full Compose stack (backend, PostgreSQL, Valkey, RustFS, Nginx, and ClamAV) uses roughly 5 GB at idle. Plan for 5 GB minimum and 8 GB recommended, plus 10 GB of free disk space. A minimal non-ClamAV run can fit in about 4 GB.
- **Operating system**: Linux (Ubuntu 20.04+, Debian 11+, CentOS Stream 9+, or equivalent). macOS and Windows with Docker Desktop are suitable for development. x86_64 is primary; ARM64 is supported with some dependency limitations.
- **Production data services**: PostgreSQL 18 (`postgres:18-alpine`), Valkey 9.1.1 (`valkey/valkey:9.1.1-alpine`), and an S3-compatible store. The Compose bundle includes RustFS 1.0 for media. SQLite is supported for development and small installs only.
- **From-source installs**: Python 3.14 (the container image and CI pin `python:3.14.8-slim-trixie`; older interpreters, including 3.11 and 3.13, are not supported), Git 2.20+, pip 21+, plus the native libraries the image installs: `build-essential`, `git`, `ffmpeg`, `libpq-dev`, `libopus-dev`, `libsrtp2-dev`, `libvpx-dev`, and `curl`.
- **Ports**: 80/443 at the edge, 8000/TCP and 30000–30100/UDP on the backend. PostgreSQL (5432), Valkey (6379), RustFS (9000/9001), and ClamAV (3310) stay on the internal Docker network by default.

See [System requirements](requirements.md) for hardware, scaling, and bandwidth details.

## Docker Compose deployment

Docker Compose is the recommended production method. Run the commands below from the root of your backend checkout — the directory containing `docker/docker-compose.yml`, `docker/Dockerfile`, and `.env.example`. Every `docker compose` command selects the file explicitly with `--project-directory . -f docker/docker-compose.yml`: the explicit project directory keeps `.env` and the `./config` / `./docker/runtime` bind mounts resolving against the checkout rather than `docker/`. The checked-in Compose file is the canonical source; do not hand-write a minimal stack, because the backend waits on `db`, `valkey`, `rustfs-init`, and `clamav` before it starts.

### Step 1: Create the secrets file

```bash
umask 077
cp .env.example .env
chmod 600 .env
```

Set strong, unique values in `.env` for:

- `POSTGRES_PASSWORD`
- `VALKEY_PASSWORD`
- `S3_ACCESS_KEY` and `S3_SECRET_KEY`
- `BACKUP_RESTIC_PASSWORD`

The Compose file uses `${VAR:?...}` for these, so startup fails immediately rather than starting services without authentication. Replace the `auto-generated-keep-secure` placeholders for `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, and `PLEXICHAT_MEDIA_KEY` with real keys (`python -c "import secrets; print(secrets.token_hex(32))"`): startup requires a secure key source and rejects the placeholder. The deploy script generates them for you; keep the values, because a new key cannot decrypt existing data. Never commit `.env` to version control.

### Step 2: Start the stack with pinned images

```bash
export BACKEND_VERSION=1.0.0a253
export CLIENT_VERSION=1.0.0a154
docker compose --project-directory . -f docker/docker-compose.yml up -d
```

`BACKEND_VERSION` and `CLIENT_VERSION` are required. `latest`, `dev`, and other floating tags are refused by default; `ALLOW_UNPINNED_IMAGES=1` is an explicit, audited override for non-production testing only. Third-party images are pinned by digest in `docker/docker-compose.yml`.

The stack starts these services:

| Service | Role | Network exposure |
| --- | --- | --- |
| `db` | PostgreSQL 18, health checked with `pg_isready`; data in the `postgres_data` volume mounted at `/var/lib/postgresql` | Internal 5432 |
| `valkey` | Valkey 9.1.1 with `--appendonly yes --requirepass`; data in `valkey_data` | Internal 6379 |
| `rustfs-perms`, `rustfs`, `rustfs-init` | One-shot ownership fix, S3 storage, and bucket creation | Internal 9000 (S3) and 9001 (console), exposed but not published |
| `cert-init` | One-shot self-signed certificate generation into `certs` | — |
| `clamav` | Upload malware scanner with the `clamav-unofficial-sigs` updater | Internal 3310 |
| `backend` | FastAPI/UVicorn; `PLEXICHAT_CONFIG=/app/config/docker-config.yaml`; writable bind mount `./config:/app/config`; state in the `plexichat_home` volume | 8000/TCP, 30000–30100/UDP |
| `client` | Nginx serving the web client and terminating TLS; proxies `/api/`, `/gateway`, `/docs`, `/openapi.json`, `/redoc`, and `/admin` to `backend:8000` | 80 and 443 |
| `backup` | restic snapshots scheduled by supercronic | — |

Startup order is enforced with `depends_on` conditions (`service_healthy` and `service_completed_successfully`). The backend runs as non-root UID 10001 and publishes unprivileged ports only. See the [Docker architecture](docker/architecture.md) and [health checks](docker/healthchecks.md) for the full topology.

To override ports or add host mounts, create a `docker-compose.override.yml` and pass it explicitly (`docker compose --project-directory . -f docker/docker-compose.yml -f docker-compose.override.yml up -d`). Compose only auto-loads an override file when it discovers the default Compose file itself, so it is ignored when `-f` is given.

### First boot

On the first start:

1. The one-shot jobs create the RustFS bucket and generate a self-signed TLS certificate in the `certs` volume. The `client` container waits for certificate generation to finish, so it cannot race ahead and crash-loop.
2. The backend applies the environment overrides to `config/docker-config.yaml` and writes that file back. The `./config` bind mount **must be writable**.
3. Database initialization and pending migrations run during startup. To run or preview migrations explicitly:

   ```bash
   docker compose --project-directory . -f docker/docker-compose.yml exec backend python main.py migrate-db
   docker compose --project-directory . -f docker/docker-compose.yml exec backend python main.py migrate-db --dry-run
   ```

4. Per-installation secrets are generated. `media.signing_key` is generated with `secrets.token_hex(32)` when it is empty or still a placeholder (`CHANGE_THIS_SIGNING_KEY`, `change-me`, or `changeme`), and `applications.webhook_signature_secret` is generated when missing. Set your own values in the config before the first start if you want to control them. `python main.py rotate-secrets` rotates only `applications.webhook_signature_secret`, not `media.signing_key`.
5. If the bootstrap admin password is lost, `docker compose --project-directory . -f docker/docker-compose.yml exec backend python main.py reset-admin-password` deletes and recreates the admin user, prints the new password once, and writes it to `~/.plexichat/admin_credentials.txt` with mode 0600. OTP setup is required on the first login with that password.

Bootstrap the stack **once with a single backend** before scaling. Starting several replicas against an uninitialized config races the one-time write of `media.signing_key` and can leave replicas with different signing keys, producing broken signed media URLs.

## Verify the deployment

```bash
docker compose --project-directory . -f docker/docker-compose.yml ps
curl -sf http://localhost:8000/api/v1/ready
curl -sf http://localhost:8000/api/v1/health | jq .
docker compose --project-directory . -f docker/docker-compose.yml exec backend python main.py self-test --status --base-url http://localhost:8000
```

`docker compose --project-directory . -f docker/docker-compose.yml ps` should report `healthy` for `db`, `valkey`, `rustfs`, `clamav`, `backend`, `client`, and `backup`. The `client` healthcheck comes from the client image (`curl -kfsS -o /dev/null https://127.0.0.1/health`), so you can also verify it with a request. `/api/v1/ready` returns `{"status":"ready"}`. `/api/v1/health` returns `status` and `version` plus advisory `events_metrics`, `is_queue_recreate_pending`, and `cross_worker_listener` fields. A healthy response looks like:

```json
{"status":"healthy","version":"1.0.0a253"}
```
 `self-test --status` is a read-only set of liveness checks that is safe to run against a live deployment.

Access points:

| Resource | URL |
| --- | --- |
| Web client | `https://localhost` (accept the self-signed certificate on first boot; HTTP redirects to HTTPS) |
| REST API | `https://localhost/api/v1` through Nginx, or `http://localhost:8000/api/v1` directly |
| Swagger UI / ReDoc / OpenAPI | `https://localhost/docs`, `https://localhost/redoc`, `https://localhost/openapi.json` |
| WebSocket gateway | `wss://localhost/gateway` (or `ws://localhost:8000/gateway` directly) |

## Health checks

| Endpoint | Meaning |
| --- | --- |
| `GET /api/v1/ready` | Pure liveness: returns 200 with `{"status":"ready"}` as soon as the HTTP server is bound. No database, Valkey, or filesystem checks. This is the endpoint used by the Docker health checks, with `Cache-Control: no-store`. |
| `GET /api/v1/health` | Deep health: `status`, `version`, and advisory events/cross-worker fields. Each advisory metric is best-effort, so a slow events layer cannot take the endpoint down. |
| `GET /api/v1/status`, `GET /api/v1/version` | Operational state, uptime, maintenance announcements, and version information. |

A root-level `GET /health` alias is also available. The Compose `backend` service overrides the image-level probe:

```yaml
# Healthcheck in Dockerfile (image default)
test: ["CMD-SHELL", "curl -sf http://localhost:8000/api/v1/ready"]
interval: 20s
timeout: 10s
retries: 5
start_period: 20s
```

```yaml
# backend healthcheck in docker/docker-compose.yml
test: ["CMD-SHELL", "curl -sf http://localhost:8000/api/v1/ready"]
interval: 20s
timeout: 10s
retries: 5
start_period: 20s
```

You can check each dependency directly. Valkey uses `REDISCLI_AUTH` so the password never appears in process arguments:

```bash
docker compose --project-directory . -f docker/docker-compose.yml exec db pg_isready -U plexichat -d plexichat
docker compose --project-directory . -f docker/docker-compose.yml exec valkey sh -c 'REDISCLI_AUTH="$VALKEY_PASSWORD" redis-cli ping'
docker compose --project-directory . -f docker/docker-compose.yml exec rustfs sh -c 'curl -f http://127.0.0.1:9000/health && curl -f http://127.0.0.1:9001/rustfs/console/health'
docker compose --project-directory . -f docker/docker-compose.yml exec clamav sh -c 'echo PING | nc -w 2 localhost 3310 | grep PONG'
docker compose --project-directory . -f docker/docker-compose.yml exec backup /scripts/healthcheck.sh
```

`docker compose --project-directory . -f docker/docker-compose.yml logs -f <service>` and `docker compose --project-directory . -f docker/docker-compose.yml config | grep -A 3 depends_on` are useful when a service stays in `starting` or becomes unhealthy. See [Health checks](docker/healthchecks.md) for every service's probe and failure remedies.

## Configuration and file paths

Plexichat loads a YAML or JSON file, deep-merges it over built-in defaults, resolves `${VAR}` placeholders, and then applies environment overrides. The loader writes effective values back to the file via `config.set()`, so configuration files are expected to be writable.

| Source | Config file location |
| --- | --- |
| `--config PATH` | Explicit path; must appear before the subcommand |
| `PLEXICHAT_CONFIG` | Explicit path from the environment |
| Auto-detected, user | `$PLEXICHAT_CONFIG_DIR/config.yaml`, otherwise `$XDG_CONFIG_HOME/plexichat/config.yaml` (legacy `~/.plexichat/config/config.yaml`); checked first |
| Auto-detected, system | `/etc/plexichat/config.yaml` (read-only, Linux only) |
| Auto-detected, project | `<project_root>/config/config.yaml` |
| Docker `backend` | `PLEXICHAT_CONFIG=/app/config/docker-config.yaml` (host path `./config/docker-config.yaml`) |

At startup the server creates the config, data, `data/media`, logs, and temp directories from `src/runtime_paths.py` (XDG bases on a fresh Linux install, the legacy `~/.plexichat` layout when that directory exists). In Docker those live in the `plexichat_home` volume at `/home/plexichat/.plexichat`. The root `config.yaml` file checked into the repository is a minimal artifacts example, not a complete default file; generate a full file with `python main.py create-config`.

A minimal production-oriented file looks like this:

```yaml
application:
  environment: "production"
server:
  host: "0.0.0.0"
  port: 8000
database:
  type: postgres
  postgres:
    host: "${POSTGRES_HOST:-localhost}"
    password: "${POSTGRES_PASSWORD}"
    sslmode: "require"
valkey:
  enabled: true
  host: "${VALKEY_HOST:-localhost}"
  password: "${VALKEY_PASSWORD}"
logging:
  level: "INFO"
  include_exception_details: false
api:
  debug: false
```

`${VAR}` requires the variable to be set; `${VAR:-default}` supplies a fallback. Keep `NO_STRICT_CONFIG=false` in production so a missing key or a type mismatch fails startup. Validate a file before rollout with `python main.py pre-flight`, which runs the full startup sequence without binding a port. See the [configuration overview](../configuration.md) and [default configuration reference](../default-config.md) for the complete key set and precedence rules, then consult the subsystem guides you use: [Database](configuration/config-database.md), [Valkey](configuration/config-valkey.md), [Authentication](configuration/config-authentication.md), [Media](configuration/config-media.md), [Voice](configuration/config-voice.md), [WebSocket](configuration/config-websocket.md), [API and server](configuration/config-api.md), [Search](configuration/config-search.md), [Email](configuration/config-email.md), [Embeds](configuration/config-embeds.md), [Static client](configuration/config-static-client.md), and [Rate limiting](configuration/config-rate-limiting.md).

## Valkey and scaling

Valkey is optional for a single development server but **required** whenever more than one worker runs. It holds sessions, rate-limit state, Snowflake IDs, and the `plexichat:events:cross_worker` pub/sub channel that forwards WebSocket events between workers. Without it, state is process-local and presence works on one instance only.

The Compose file documents the scaling rules:

```bash
# Bootstrap once with a single backend, then scale:
BACKEND_REPLICAS=4 \
  docker compose --project-directory . -f docker/docker-compose.yml up --scale backend=4 -d
```

- Set `BACKEND_REPLICAS=N` as well as `--scale backend=N`. The backend divides its fleet-wide PostgreSQL connection budget (90 by default) by this value; leaving it at 1 with four replicas opens four times too many sockets.
- Comment out both `backend` `ports` mappings when scaling: 8000/TCP and 30000–30100/UDP can bind only once per host. The `client` Nginx at `:443` load-balances to `backend:8000` over Docker DNS.
- `deploy.resources.limits` are per replica, so budget roughly `N × backend CPU/memory` plus the fixed services.
- Docker Swarm uses `BACKEND_SWARM_REPLICAS` for `deploy.replicas`; plain `docker compose up` ignores it and uses `--scale`.

For large deployments, use shared PostgreSQL, shared Valkey, and shared media storage (S3 or a shared filesystem), and keep WebRTC sessions sticky at the load balancer. See [Valkey configuration](configuration/config-valkey.md), [Connection pooling](docker/connection-pooling.md), and [Production setup](docker/production-setup.md).

## Security basics

- Keep `.env` at mode 0600, never commit it, and use the strong values set in Step 1.
- The self-signed certificate from `cert-init` is for first boot only. Replace it with a CA-issued certificate before production; the [hardened deployment profile](hardened.md) provides a concrete overlay with nginx, TLS, strict origins/CORS, an admin allowlist, ClamAV, least privilege, auditing, and secrets.
- Prefer TLS at the edge and keep the backend unpublished. When you terminate TLS at a proxy, configure `api.trusted_proxies` with the proxy address (`api.trust_x_forwarded_for` exists in the defaults but is not consumed by the committed code); see [API and server configuration](configuration/config-api.md).
- If the web client reaches the API on a different origin, set `PLEXICHAT_CONNECT_SRC` to that origin so the client's CSP `connect-src` allows it (the default is `'self'`).
- Enable 2FA for operator accounts and review [Security best practices](../security.md) before exposing the server.

## Backups

The `backup` service takes restic snapshots of PostgreSQL, the application home (including keyrings), and media on `BACKUP_SCHEDULE` (default `0 2 * * *`).

```bash
docker compose --project-directory . -f docker/docker-compose.yml exec backup /scripts/backup.sh run
docker compose --project-directory . -f docker/docker-compose.yml exec backup /scripts/backup.sh list
```

Durable data lives in named volumes: `postgres_data`, `valkey_data`, `rustfs_data`, `plexichat_home`, `certs`, `backup_repo`, `clamav_db`, and the optional `meilisearch_data` / `elasticsearch_data`. Volumes survive container restarts; `docker compose --project-directory . -f docker/docker-compose.yml down -v` deletes them. Back up your config and `.env` alongside the volumes, and protect the keyrings under `plexichat_home` — losing them makes encrypted data unrecoverable. See [Disaster recovery](disaster-recovery.md) and [Versioning and updates](versioning.md).

## Run from source

Use this mode for small installs, development, or debugging. Install Python 3.14.8 with venv support and the native libraries, then install the hashed runtime lock:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3 python3-venv python3-dev git build-essential \
  ffmpeg libpq-dev libopus-dev libsrtp2-dev libvpx-dev curl

python3 --version   # must report 3.14.x
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install --require-hashes -r requirements/base.txt
```

Generate and check the configuration, then start the server:

```bash
python main.py create-config
# Edit $XDG_CONFIG_HOME/plexichat/config.yaml (legacy ~/.plexichat/config/config.yaml) as shown above

# Required on first run: startup refuses an insecure key source. Generate one
# key and reuse the same value on every start (a new key cannot decrypt the
# existing keyring).
export PLEXICHAT_SYSTEM_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
python main.py pre-flight
python main.py --host 0.0.0.0 --port 8000 start
```

`main.py` is a thin wrapper that delegates to `src.cli.main`; with no subcommand it runs `start`. Useful subcommands are `version`, `self-test` (`--status` for read-only checks), `migrate-db` (`--dry-run`), `rotate-secrets`, `reset-admin-password`, and `create-config`. Global options (`--config`, `--host`, `--port`) must appear before the subcommand.

A minimal systemd unit for a source install (save it as `/etc/systemd/system/plexichat.service`):

```ini
[Unit]
Description=Plexichat Server
After=network.target postgresql.service valkey.service

[Service]
Type=simple
User=plexichat
Group=plexichat
WorkingDirectory=/opt/plexichat
# Key material and other settings (mode 0600, owned by plexichat). The server
# refuses to start without a secure key source such as PLEXICHAT_SYSTEM_KEY.
EnvironmentFile=-/opt/plexichat/.env
ExecStart=/opt/plexichat/.venv/bin/python main.py start
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Run `sudo systemctl daemon-reload && sudo systemctl enable --now plexichat` and check with `sudo systemctl status plexichat`. For production, point the source install at PostgreSQL 18 and Valkey rather than SQLite, and keep `NO_STRICT_CONFIG=false`.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Compose exits immediately | A required variable is empty: `POSTGRES_PASSWORD`, `VALKEY_PASSWORD`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `BACKUP_RESTIC_PASSWORD`, `BACKEND_VERSION`, or `CLIENT_VERSION`. |
| `backend` is `unhealthy` | `docker compose --project-directory . -f docker/docker-compose.yml logs --tail 100 backend`; confirm `db`, `valkey`, `rustfs-init`, and `clamav` reached their required conditions with `docker compose --project-directory . -f docker/docker-compose.yml ps`. |
| Database errors | `docker compose --project-directory . -f docker/docker-compose.yml exec backend env | grep POSTGRES` and `docker compose --project-directory . -f docker/docker-compose.yml logs db --tail 50`; verify credentials, SSL mode, and free disk space. |
| Valkey errors | `docker compose --project-directory . -f docker/docker-compose.yml exec valkey sh -c 'REDISCLI_AUTH="$VALKEY_PASSWORD" redis-cli ping'`; confirm `VALKEY_PASSWORD` matches `.env`. |
| Config validation failure | `python main.py pre-flight`; check YAML syntax and types, and leave `NO_STRICT_CONFIG=false` in production. |
| Port conflict | 80, 443, 8000, or UDP 30000–30100 is already in use; change the mapping in an override or stop the conflicting process. |
| WebSocket fails | The proxy must forward `Upgrade` and `Connection: upgrade` with long timeouts, and the firewall must allow 443 (and the UDP voice range if you use voice). |
| Lost admin password | `docker compose --project-directory . -f docker/docker-compose.yml exec backend python main.py reset-admin-password`. |

For a full list of checks and fixes, see [Docker troubleshooting](docker/troubleshooting.md) and the [Docker health checks](docker/healthchecks.md) page.

## Related documentation

- [Deployment index](index.md) and [deployment overview](overview.md)
- [System requirements](requirements.md)
- [Docker quick start](docker/quick-start.md), [Docker configuration](docker/configuration.md), and [Docker architecture](docker/architecture.md)
- [Configuration overview](../configuration.md) and [default configuration reference](../default-config.md)
- [Database configuration](configuration/config-database.md) and [Valkey configuration](configuration/config-valkey.md)
- [Hardened deployment profile](hardened.md) and [Security best practices](../security.md)
- [Disaster recovery](disaster-recovery.md), [Versioning and updates](versioning.md), and [Performance guide](../performance.md)
