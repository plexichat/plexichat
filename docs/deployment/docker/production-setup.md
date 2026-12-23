# Production setup

This guide deploys the Docker Compose stack defined by `docker/docker-compose.yml` in this repository to a single production host. It covers pinned images, secret handling, TLS, network exposure, backups, scaling, and upgrades. Read [Docker architecture](architecture.md) for the service topology and [Access points](index.md#access-points) for the port map before continuing.

All commands below are run from `plexichat/`, the directory that contains `docker/docker-compose.yml`. Because the Compose file is not at the repository root, prefix `docker compose` with `--project-directory . -f docker/docker-compose.yml` (from a deploy-script install directory, where `docker-compose.yml` sits next to `.env`, the short form works).

## Prerequisites

- Docker Engine 20.10 or later with Docker Compose 2.0 or later.
- At least 5 GB RAM and 10 GB free disk space; 8 GB RAM is recommended. ClamAV keeps roughly 1.2 GB of signatures at rest and uses about 2.4 GB during a signature reload, so a host with scanning enabled needs the larger figure.
- A DNS name and a valid TLS certificate for real users. The stack generates a self-signed certificate on first boot; replace it before going public.
- Pinned release tags for both `BACKEND_VERSION` and `CLIENT_VERSION`. Both variables are **required** by `docker/docker-compose.yml`; deploy and config verification reject `latest`, `dev`, and other floating tags unless `ALLOW_UNPINNED_IMAGES=1` is explicitly set for audited, non-production use.
- A backup destination. The local `backup_repo` volume is convenient for fast recovery but is deleted by `docker compose down -v`; configure `BACKUP_SECONDARY_REPO` for off-site snapshots.

## Pre-production checklist

- [ ] `.env` was created from `.env.example` with `umask 077`, is mode `0600`, and is never committed.
- [ ] Strong, unique values are set for `POSTGRES_PASSWORD`, `VALKEY_PASSWORD`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, and `BACKUP_RESTIC_PASSWORD`. Compose uses `${VAR:?...}` expansion for these, so an unset or empty value fails fast instead of starting an unauthenticated service.
- [ ] `BACKEND_VERSION` and `CLIENT_VERSION` are explicit release tags. Third-party image refs are digest-pinned in `docker/docker-compose.yml` and tracked in `docker/image-digests.lock.json`; `make verify-supply-chain` passes.
- [ ] Real TLS certificates are ready to replace the generated self-signed pair in the `certs` volume.
- [ ] The firewall exposes only 80/TCP and 443/TCP to untrusted networks. Direct backend ports are restricted.
- [ ] `BACKUP_SECONDARY_REPO` is configured and at least one restore has been tested.
- [ ] Monitoring probes `/api/v1/ready` and `/api/v1/health` are in place.

## Deploying the stack

### 1. Create the secrets file

```bash
(umask 077 && cp .env.example .env && chmod 600 .env)
```

Edit `.env` and fill in every required value. Generate secrets with a CSPRNG, for example:

```bash
openssl rand -base64 32
```

Set the two required image tags (the values below show the format; use a released pair from the release notes):

```bash
BACKEND_VERSION=1.0.0a253
CLIENT_VERSION=1.0.0a154
```

The deploy scripts generate `config/docker-config.yaml` and `docker/runtime/client-config.js` for you. If you run from a clone, create these before starting: the backend mounts `./config` at `/app/config` **writable** and rewrites `docker-config.yaml` on every start (it applies environment overrides and generates `media.signing_key` on first boot). Point `docker/runtime/client-config.js` at your public HTTPS origin rather than the template's `http://localhost:8000` `serverUrl`; the client image only injects this file at runtime, so no client rebuild is needed.

### 2. Boot once with a single backend

Start the stack with one backend on a fresh install:

```bash
BACKEND_VERSION=1.0.0a253 CLIENT_VERSION=1.0.0a154 docker compose up -d
```

A fresh install must be bootstrapped with a single backend: the first start writes `config/docker-config.yaml` and generates `media.signing_key`. Starting several replicas against an uninitialized config races that one-time write and can leave replicas with different signing keys, which breaks signed media URLs. Scale out only after this first boot succeeded.

### 3. Verify the deployment

```bash
docker compose ps
curl -sf http://localhost:8000/api/v1/ready
curl -sf http://localhost:8000/api/v1/health | python3 -m json.tool
curl -k https://localhost/          # only until a real certificate is installed
```

`GET /api/v1/ready` returns `{"status":"ready"}` as soon as the HTTP server is bound; it is a pure liveness signal with no database or Valkey checks. `GET /api/v1/health` returns `status`, `version`, and advisory `events_metrics`, `is_queue_recreate_pending`, and `cross_worker_listener` fields. See [Monitoring](#monitoring) and [Health checks](healthchecks.md) for the full probe list.

### 4. Capture the bootstrap admin password

On the first start of a fresh install the backend creates the `admin` user with a random password, hashes it with Argon2id, and hands the plaintext to the operator:

- It is printed **once** to the container console under a `PLEXICHAT FIRST BOOT` banner.
- By default it is also written atomically with mode `0600` to `~/.plexichat/admin_credentials.txt` — in the container this is `/home/plexichat/.plexichat/admin_credentials.txt`, inside the persistent `plexichat_home` volume. A failure to perform that secure write is fatal: first boot does not continue with an unknown password. This file is included in the default backup (`BACKUP_INCLUDE_HOME=true`).

```bash
docker compose logs backend | grep -A 8 "PLEXICHAT FIRST BOOT"
docker compose exec backend cat /home/plexichat/.plexichat/admin_credentials.txt
```

Set `PLEXICHAT_NO_SAVE_ADMIN_CREDENTIALS=1` in `.env` to disable the disk write; the console banner is always emitted. Change the password at first login, complete the required 2FA setup, and remove or rotate the credential file once it has been stored in your secrets manager. The `reset-admin-password` CLI command regenerates the password if it is lost.

## Security hardening

### Strong secrets and supply chain

Generate every secret independently (`openssl rand -base64 32`) and keep `.env` in a secret manager rather than in Git. The Compose file fails fast when `POSTGRES_PASSWORD`, `VALKEY_PASSWORD`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, or `BACKUP_RESTIC_PASSWORD` is empty or unset.

The Plexichat `backend`, `client`, and `backup` images use `${BACKEND_VERSION:?...}` and `${CLIENT_VERSION:?...}`; there is no floating default. Third-party images are pinned to concrete tags **and** SHA256 digests (PostgreSQL 18, Valkey 9.1.1, RustFS 1.0.0, ClamAV 1.5.4, and the optional search/moderation images), recorded in `docker/image-digests.lock.json`. Verify a deployment before promoting it:

```bash
make verify-supply-chain
```

That target runs the Compose pinning check and the supply-chain verification script. If you must use an unpinned image for a local experiment, set `ALLOW_UNPINNED_IMAGES=1` explicitly and never in production.

### TLS and the reverse proxy

The one-shot `cert-init` service generates a self-signed `/certs/fullchain.pem` and `/certs/privkey.pem` when they do not already exist, then exits (`restart: "no"`). The `client` service mounts the same `certs` volume at `/etc/nginx/certs` and waits for `cert-init` to complete before starting. Port 80 and port 443 are the client's published ports; the client image terminates TLS and reverse-proxies the API to `backend:8000` on the internal network.

For production, replace the generated pair with a certificate for your domain. After obtaining `fullchain.pem` and `privkey.pem` from your CA:

```bash
docker compose cp /path/to/fullchain.pem client:/etc/nginx/certs/fullchain.pem
docker compose cp /path/to/privkey.pem client:/etc/nginx/certs/privkey.pem
docker compose restart client
```

The files live in the named `certs` volume, so they survive container restarts and recreation; `docker compose down -v` deletes them and you must provision them again.

The client container deliberately receives **no** `env_file`, so `.env` secrets are never exposed to the perimeter service. The only variable it consumes is `PLEXICHAT_CONNECT_SRC`, which renders into the client's CSP `connect-src` list (default `'self'`). If `serverUrl` in `docker/runtime/client-config.js` points at a different origin, add that origin to `PLEXICHAT_CONNECT_SRC` in `.env` or the browser will block API requests.

A hardened edge override is provided at `docs/deployment/hardened/docker-compose.hardened.yml`; it binds backend ports to loopback, mounts a hardened Nginx configuration with real certificates, and keeps the same secret handling. See [Hardened deployment](../hardened.md).

### Network isolation

All services share the default bridge network (`plexichat_default`) and reach each other by service name. Only these ports are published to the host by default:

| Service | Host port | Internal name |
| --- | --- | --- |
| `client` (Nginx) | 80/TCP, 443/TCP | — |
| `backend` (single replica) | 8000/TCP, 30000–30100/UDP | `backend:8000` |

Everything else uses `expose` and is reachable only inside the network: `db:5432`, `valkey:6379`, `rustfs:9000` and `:9001`, `clamav:3310`, and the profile-gated search services (`meilisearch:7700`, `elasticsearch:9200`). Do not publish them permanently; add a temporary `docker-compose.override.yml` only for debugging and remove it afterwards.

Keep 8000/TCP and the 30000–30100/UDP voice range off the public interface. For example:

```bash
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
iptables -A INPUT -p tcp --dport 8000 -j DROP
iptables -A INPUT -p udp --dport 30000:30100 -j DROP
```

Adjust the last two rules if you intentionally serve the API or WebRTC media directly; the normal production path is through the client proxy.

### Non-root backend and least privilege

The backend image creates the unprivileged user `plexichat` (UID/GID 10001) with `HOME=/home/plexichat` and drops all Linux capabilities (`cap_drop: ALL`). Every service also sets `security_opt: no-new-privileges:true`, and the backend and backup use `init: true` to reap orphaned children. The `plexichat_home` volume is mounted at `/home/plexichat/.plexichat` — it must not be moved under `/root`, which is mode `0700` and untraversable by UID 10001.

```bash
docker compose exec backend id
# uid=10001(plexichat) gid=10001(plexichat) groups=10001(plexichat)
```

### Resource limits

Every `deploy.resources.limits` entry is **per replica**. Defaults in the Compose file are 2 CPU / 2 GB for backend and database, 1 CPU / 2 GB for Valkey, 2 CPU / 4 GB for ClamAV, and 1 CPU / 512 MB for the client, with small reservations. Override them in `.env` to fit the host:

```bash
BACKEND_CPU_LIMIT=2
BACKEND_MEM_LIMIT=2G
BACKEND_CPU_RESERVATION=0.5
BACKEND_MEM_RESERVATION=512M
DB_CPU_LIMIT=2
DB_MEM_LIMIT=2G
VALKEY_MEM_LIMIT=2G
CLAMAV_MEM_LIMIT=4G
```

Reserve at least 2 GB for ClamAV: signatures need about 1.2 GB at rest and about 2.4 GB during a reload. A scaled-out fleet needs roughly N times the backend CPU and memory plus the fixed services.

### Log handling

Logs can contain sensitive data. Restrict them to the Docker user and cap rotation:

```yaml
# docker-compose.override.yml
services:
  backend:
    logging:
      driver: "json-file"
      options:
        max-size: "10m"
        max-file: "3"
```

Forward to a central log host if required:

```bash
docker compose logs -f backend | logger -t plexichat-backend
```

## Database connections

`DB_POOL_MIN_CONNECTIONS` and `DB_POOL_MAX_CONNECTIONS` default to `5` and `20` in `.env.example`; high-concurrency production deployments typically use `20` and `100`–`200`. Related settings are `DB_POOL_CONNECT_TIMEOUT`, `DB_POOL_MAX_IDLE_TIME`, `DB_POOL_ENABLE_VALIDATION`, `DB_POOL_VALIDATION_INTERVAL`, and `DB_POOL_VALIDATION_QUERY`.

```bash
DB_POOL_MIN_CONNECTIONS=20
DB_POOL_MAX_CONNECTIONS=100
DB_POOL_CONNECT_TIMEOUT=10
DB_POOL_MAX_IDLE_TIME=300
```

If you scale the backend, set `BACKEND_REPLICAS=N`. The backend divides its fleet-wide PostgreSQL connection budget (90 by default) by this value; leaving it at `1` while running four replicas opens about four times too many sockets and can exhaust Postgres. See [Connection pooling](connection-pooling.md).

## Backups and restore

The `backup` service is built from `docker/backup/Dockerfile` (Alpine with `restic`, `postgresql-client`, and `supercronic`). It writes encrypted, deduplicated snapshots to the `backup_repo` volume at `/repo` on a schedule and applies retention after each run. Each snapshot contains:

- `tmp/backup/db/plexichat.sql.gz` — a gzipped PostgreSQL dump;
- `plexichat-home/` — config, keyrings, and `admin_credentials.txt`;
- `rustfs-data/` — uploaded media.

`BACKUP_RESTIC_PASSWORD` is required. The other settings mirror `docker/backup/scripts/common.sh`:

| Variable | Default | Description |
| --- | --- | --- |
| `BACKUP_RESTIC_PASSWORD` | required | Restic repository password |
| `BACKUP_SCHEDULE` | `0 2 * * *` | supercronic schedule |
| `BACKUP_KEEP_DAILY` | `7` | Daily snapshots to keep |
| `BACKUP_KEEP_WEEKLY` | `4` | Weekly snapshots to keep |
| `BACKUP_KEEP_MONTHLY` | `6` | Monthly snapshots to keep |
| `BACKUP_KEEP_YEARLY` | `0` | Yearly snapshots to keep |
| `BACKUP_INCLUDE_DB` / `BACKUP_INCLUDE_HOME` / `BACKUP_INCLUDE_MEDIA` | `true` | Snapshot sections |
| `BACKUP_SECONDARY_REPO` / `BACKUP_SECONDARY_PASSWORD` | empty | Optional off-site repository |
| `BACKUP_SUCCESS_HOOK` / `BACKUP_FAILURE_HOOK` | empty | Post-run alert hooks |

```bash
# Run a backup now
docker compose exec backup /scripts/backup.sh run
# List snapshots / show repository statistics
docker compose exec backup /scripts/backup.sh list
docker compose exec backup /scripts/backup.sh stats
# Verify repository integrity
docker compose exec backup /scripts/backup.sh check
# Restore the database from the latest snapshot
docker compose exec -e RESTORE_CONFIRM=yes backup /scripts/backup.sh restore-db latest
# Restore all files to /tmp/restore inside the backup container
docker compose exec backup /scripts/backup.sh restore latest /tmp/restore
```

The backup healthcheck runs `/scripts/healthcheck.sh` every five minutes: it requires supercronic to be running and a successful-backup marker younger than 48 hours (with a 48-hour grace window before the first run). It catches dead cron loops, bad mounts, empty passwords, and failed runs. Check it with `docker compose ps backup`.

Set `BACKUP_SECONDARY_REPO` to a restic-compatible URI such as `s3:...`, `sftp:...`, `b2:...`, or a mounted local path to write a second snapshot off-site. Encryption keys supplied only as environment variables (`PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY`) are **not** part of a snapshot; store them separately. Full procedures, including restore on a fresh host, are in [Disaster recovery](../disaster-recovery.md).

## Scaling

### Cross-worker architecture

Each backend worker runs the full application, and Valkey coordinates state between them:

1. **Sessions** — `SessionManager` registers each connection in Valkey: `user:{id}:connections` is a set of `<worker_id>:<connection_id>` members (24 h safety TTL) and `conn:{id}:info` is a hash with the owning worker and user (1 h safety TTL). Every worker can therefore see connections owned by other workers.
2. **Event dispatch** — a worker publishes events to the Valkey pub/sub channel `plexichat:events:cross_worker` (the configured key prefix `plexichat:` plus the channel name) over a dedicated subscription client. Each other worker's listener forwards the event to its own local WebSocket connections.
3. **Loop avoidance** — published messages carry the originating worker ID; the listener ignores its own echoes so no client receives an event twice.
4. **Reconnection** — a dropped listener connection reconnects with exponential backoff from 1 s up to a 60 s cap, resetting after roughly 60 s of healthy polls. Its state is exposed at `GET /api/v1/health` under `cross_worker_listener` (`enabled`, `status`, `backoff_sec`, `poll_count`, `running`, `worker_id`, `dedupe`, `tuning`).

### Scale-out procedure

Valkey is **required** for more than one replica. Rate limiting must also use Valkey (or database) storage: the in-memory fallback keeps counters per process, so independent workers can allow more requests than the configured limit.

1. Bootstrap a fresh stack once with a single backend, as described above, so `config/docker-config.yaml` and `media.signing_key` are written once.
2. Keep `VALKEY_ENABLED=true` in `.env` and confirm `docker compose ps valkey` reports `healthy`.
3. Set `BACKEND_REPLICAS` to the intended replica count so the PostgreSQL connection budget is divided correctly.
4. Comment out the `ports` section on the `backend` service: host ports 8000/TCP and 30000–30100/UDP can bind only once. The client Nginx at `:443` reverse-proxies to `backend:8000` internally.
5. Start the replicas:

```bash
BACKEND_REPLICAS=4 docker compose up --scale backend=4 -d
```

Plain `docker compose up` uses `--scale`; it ignores `deploy.replicas` and `deploy.update_config`. Under Docker Swarm, `BACKEND_SWARM_REPLICAS` (default `1`) sets the replica count and `update_config` rolls one worker at a time with `start-first` and rollback on failure. Remember that resource limits are per replica.

For deployments beyond a single host, run multiple backend replicas behind your own TLS ingress, use a managed PostgreSQL and Valkey service, and store media in S3-compatible object storage with persistent volumes. The Compose file in this repository is the single-host reference deployment; see [Architecture](architecture.md) for the data flows such a setup must preserve.

## Upgrades

1. Review the release notes and record the running version:

```bash
curl -sf http://localhost:8000/api/v1/version
```

2. Take a backup before changing images:

```bash
docker compose exec backup /scripts/backup.sh run
docker compose exec db pg_dump -U plexichat plexichat > backup.sql
```

3. Set the new pinned `BACKEND_VERSION` and `CLIENT_VERSION` in `.env`. If third-party pins change, update both `docker/docker-compose.yml` and `docker/image-digests.lock.json`, then rerun `make verify-supply-chain`.
4. Pull and recreate the services:

```bash
docker compose pull
docker compose up -d
```

5. Apply pending migrations explicitly. A dry run is available:

```bash
docker compose exec backend python main.py migrate-db --dry-run
docker compose exec backend python main.py migrate-db
```

6. Verify health, version, and a real user flow: `/api/v1/ready`, `/api/v1/health`, `/api/v1/version`, admin login, a message, a file upload, and a WebSocket connection. Roll the upgrade out to staging first; migration and version details are in [Versioning and updates](../versioning.md).

7. To roll back, restore the previous version pins and repeat steps 4–6. If the database must also be rolled back, stop writers and restore a pre-upgrade snapshot:

```bash
docker compose stop backend
docker compose exec -e RESTORE_CONFIRM=yes backup /scripts/backup.sh restore-db <pre-upgrade-snapshot-id>
docker compose up -d
```

## Monitoring

Docker healthchecks enforce startup order and feed `docker compose ps`:

| Service | Probe | Interval / timeout / retries / start period |
| --- | --- | --- |
| `backend` | `curl -sf http://localhost:8000/api/v1/ready` | 20 s / 10 s / 5 / 20 s |
| `db` | `pg_isready -U $POSTGRES_USER -d $POSTGRES_DB` | 10 s / 5 s / 10 / — |
| `valkey` | authenticated `redis-cli ping` via `REDISCLI_AUTH` | 10 s / 5 s / 10 / — |
| `rustfs` | S3 `/health` and console health endpoints | 15 s / 10 s / 10 / 40 s |
| `clamav` | `PING` over TCP 3310 | 30 s / 10 s / 5 / 120 s |
| `backup` | `/scripts/healthcheck.sh` | 5 m / 10 s / 3 / 2 m |

The client container's healthcheck comes from the client image, not Compose (`curl -kfsS -o /dev/null https://127.0.0.1/health`, 30 s interval, 5 s timeout, 3 retries, 20 s start period). Probe it directly with `curl -f http://localhost/` and `curl -kf https://localhost/`.

For external monitoring, probe `GET /api/v1/ready` for liveness and `GET /api/v1/health` for status, version, and advisory event/cross-worker metrics. Both send `Cache-Control: no-store`. Do not treat `/api/v1/health` as a database or Valkey probe: verify those dependencies directly when investigating an incident:

```bash
docker compose exec db pg_isready -U plexichat -d plexichat
docker compose exec valkey sh -c 'REDISCLI_AUTH="$VALKEY_PASSWORD" redis-cli ping'
docker compose exec rustfs sh -c 'curl -f http://127.0.0.1:9000/health'
docker compose exec clamav sh -c 'echo PING | nc -w 2 localhost 3310 | grep PONG'
```

Alert when an HTTP probe fails, when `docker compose ps` marks a service unhealthy, or when `cross_worker_listener.status` stays `reconnecting` or `disconnected` on a scaled deployment. The full per-service probe reference is in [Health checks](healthchecks.md).

Finally, never run `docker compose down -v` on a live production host: it deletes **all** named volumes, including `backup_repo`. Use `docker compose down` (without `-v`) for maintenance.

## Next steps

- [Quick start](quick-start.md) — local setup.
- [Configuration](configuration.md) — environment variables and runtime config.
- [Connection pooling](connection-pooling.md) — pool tuning details.
- [Health checks](healthchecks.md) — service probe reference.
- [Troubleshooting](troubleshooting.md) — common failures.
