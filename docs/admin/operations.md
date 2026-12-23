# Operations guide

This guide covers day-to-day operation of a Plexichat deployment: health checks, routine maintenance, backups, database migrations, monitoring, upgrades, and incident response. Commands assume the Docker Compose stack unless a source-install alternative is noted (from a repository checkout, prefix `docker compose` with `--project-directory . -f docker/docker-compose.yml`); Compose service names come from the [Docker Compose stack](../../docker/README.md). Keep the [admin index](index.md) open for related topics.

## Before you begin

- Use an admin account with the permissions the task needs. Admin API routes also enforce host restriction, so call them from an allowed host (see the [RBAC guide](rbac.md) and the [security guide](security.md)).
- Keep these references handy: [versioning and updates](../deployment/versioning.md), [disaster recovery](../deployment/disaster-recovery.md), [migration management](../migrations.md), and [troubleshooting](troubleshooting.md).
- Know where state lives. Defaults from `src/config_defaults.py` and `src/runtime_paths.py`:
  - Config: `$XDG_CONFIG_HOME/plexichat/config.yaml` (legacy `~/.plexichat/config/config.yaml`; override with `python main.py --config PATH`).
  - Logs: `$XDG_STATE_HOME/plexichat/logs` (legacy installs keep `~/.plexichat/logs`; `media.logs_dir`).
  - Data, media, temp: `$XDG_DATA_HOME/plexichat`, `$XDG_DATA_HOME/plexichat/media`, `$XDG_CACHE_HOME/plexichat` (legacy `~/.plexichat/data`, `~/.plexichat/data/media`, `~/.plexichat/temp`).
  - In Docker the config is `/app/config/docker-config.yaml`; the backup container sees `~/.plexichat` as `/plexichat-home` and RustFS storage as `/rustfs-data`.
- Know the API shape: the API prefix is `/api/v1` by default (`config.api_prefix`), and both `GET /api/v1/health` and `GET /health` are served (`src/api/routes/health.py`, `src/api/app.py`).

## Check health

### Probes

`src/api/routes/health.py` exposes two different probes:

| Probe | Meaning | Use |
|---|---|---|
| `GET /api/v1/ready` | Pure liveness: returns `200` with `{"status":"ready"}` as soon as the HTTP server is bound. No database, Valkey, or filesystem check. Sets `Cache-Control: no-store`. | Docker/Kubernetes readiness and startup ordering. |
| `GET /api/v1/health` | Deep health: returns `status` (`"healthy"`), `version`, and advisory `events_metrics`, `is_queue_recreate_pending`, and `cross_worker_listener` fields. Each advisory metric is wrapped so a failure there does not take the endpoint down; on an internal error it returns HTTP 500. | Investigation, not load balancing. |

`GET /health` mirrors the deep probe through a route in `src/api/app.py`. The version string comes from `utils.version.current_string()` (backed by `src/server/lifecycle.py`), not from a hardcoded value.

### Quick checks

```bash
# Liveness (what Docker polls)
curl -sf http://127.0.0.1:8000/api/v1/ready
# Expected: {"status":"ready"}

# Deep health
curl -sf http://127.0.0.1:8000/api/v1/health | python3 -m json.tool

# Compose service health summary
docker compose ps
```

`events_metrics` reports dropped events, subscribers, queue size/max, and critical subscribers; `is_queue_recreate_pending` flags an uvicorn reload or closed-loop drift before the next dispatch migrates the queue. Treat these as diagnostics: a non-empty degraded metric is worth investigating, but the contract clients rely on is `status` + `version`.

### Per-service checks

Full healthcheck definitions, intervals, and failure playbooks are in [Docker healthchecks](../deployment/docker/healthchecks.md). The essentials:

```bash
docker compose exec db pg_isready -U plexichat -d plexichat
docker compose exec valkey sh -c 'REDISCLI_AUTH="$VALKEY_PASSWORD" redis-cli ping'
docker compose exec rustfs sh -c 'curl -f http://127.0.0.1:9000/health && curl -f http://127.0.0.1:9001/rustfs/console/health'
docker compose exec clamav sh -c 'echo PING | nc -w 2 localhost 3310 | grep PONG'
docker exec plexichat-backup-1 /scripts/healthcheck.sh; echo "backup health exit=$?"
```

The backup healthcheck (`docker/backup/scripts/healthcheck.sh`) passes only when supercronic is running **and** either a successful-backup marker is newer than 48 hours or the container is still inside its 48-hour first-run grace window. It therefore catches dead cron loops, broken mounts, an empty `BACKUP_RESTIC_PASSWORD`, and failed backup runs.

## Routine operations

These are suggested cadences, not product contracts. Adapt them to your SLO and alerting.

### Daily

```bash
docker compose ps                                   # all services up/healthy
curl -sf http://127.0.0.1:8000/api/v1/ready
curl -sf http://127.0.0.1:8000/api/v1/health | python3 -m json.tool
docker compose logs backend --tail 200               # scan for errors/exceptions
docker compose exec db pg_isready -U plexichat -d plexichat
docker exec plexichat-backup-1 /scripts/healthcheck.sh
docker exec plexichat-backup-1 /scripts/backup.sh list
```

- Review failed logins, new admin accounts, and permission changes in the audit log.
- Confirm the latest restic snapshot exists and the backup container is healthy.
- Watch resource trends: CPU, memory, disk, API response time, error rate, and connection-pool saturation. Set your own thresholds (for example p95 response time well under one second and low single-digit error rate); the numbers in older runbooks are examples, not enforced limits.

### Weekly

- Review admin accounts and role assignments; remove unused accounts ([RBAC](rbac.md)).
- Review audit logs for sensitive actions and unusual patterns; verify approval-workflow and audit-logging settings.
- Check response-time and slow-query trends, cache hit rate, and capacity growth.
- Verify log rotation and log file sizes; archive old logs if your retention policy requires it. Check database size, index health, and bloat.

### Monthly

- Run vulnerability scans, review dependency updates and security advisories, and re-certify admin access.
- Verify backups and test a restore in staging (see below); review retention settings and off-site replication.
- Review available updates, test them in staging, and schedule production updates ([versioning](../deployment/versioning.md)).
- Produce a status report: availability, performance, security incidents, capacity, and changes.

## Back up and restore

The Compose stack includes a `backup` service that uses restic to make deduplicated, encrypted snapshots. Its behaviour is defined in `docker/backup/scripts/common.sh`, `backup.sh`, and `entrypoint.sh`; the full variable list is in the [Docker stack README](../../docker/README.md) and [disaster recovery](../deployment/disaster-recovery.md).

### What a snapshot contains

| Path in snapshot | Source | Contents |
|---|---|---|
| `tmp/backup/db/plexichat.sql.gz` | `pg_dump` of PostgreSQL | Full database dump |
| `plexichat-home/` | `/plexichat-home` volume | Config, keyrings, `.machine_key` |
| `rustfs-data/` | `/rustfs-data` volume | Uploaded media and attachments |

Each path is controlled by `BACKUP_INCLUDE_DB`, `BACKUP_INCLUDE_HOME`, and `BACKUP_INCLUDE_MEDIA` (all default `true`).

### Schedule and retention

`BACKUP_SCHEDULE` is a cron expression run by supercronic; the default is `0 2 * * *` (daily at 02:00). Retention is applied after each backup with `restic forget ... --prune`:

| Variable | Default | Meaning |
|---|---|---|
| `BACKUP_KEEP_DAILY` | `7` | Daily snapshots to keep |
| `BACKUP_KEEP_WEEKLY` | `4` | Weekly snapshots to keep |
| `BACKUP_KEEP_MONTHLY` | `6` | Monthly snapshots to keep |
| `BACKUP_KEEP_YEARLY` | `0` | Yearly snapshots to keep |

Set `BACKUP_SECONDARY_REPO` (and `BACKUP_SECONDARY_PASSWORD`) to replicate to a second restic repository off-site, for example `s3:...`, `sftp:...`, `b2:...`, or a local path. `BACKUP_SUCCESS_HOOK` and `BACKUP_FAILURE_HOOK` are shell commands run with `HOOK_STATUS`/`HOOK_TIME` set, for alerting.

### Commands

```bash
# List snapshots
docker exec plexichat-backup-1 /scripts/backup.sh list

# Run a backup now
docker exec plexichat-backup-1 /scripts/backup.sh run

# Show repository statistics
docker exec plexichat-backup-1 /scripts/backup.sh stats

# Verify repository integrity
docker exec plexichat-backup-1 /scripts/backup.sh check

# Restore the database from the latest snapshot
docker exec -e RESTORE_CONFIRM=yes plexichat-backup-1 /scripts/backup.sh restore-db latest

# Restore every file from a snapshot (defaults to /restore inside the container)
docker exec plexichat-backup-1 /scripts/backup.sh restore latest /tmp/restore

# Restore only specific paths
docker exec plexichat-backup-1 /scripts/backup.sh restore latest /tmp/restore --include /plexichat-home

# Remove stale locks if a run was interrupted
docker exec plexichat-backup-1 /scripts/backup.sh unlock
```

`restore-db` requires `RESTORE_CONFIRM=yes` (or an interactive `yes`), stages the snapshot dump in a private directory, validates it (gzip integrity, complete `pg_dump` plain-format payload, `BACKUP_RESTORE_MAX_BYTES` cap) before `psql` runs, then applies it in a single transaction with `ON_ERROR_STOP` so a failure rolls back instead of partially overwriting the database. It logs `AUDIT database-restore ...` lines (also appended to `BACKUP_AUDIT_LOG` when set), so run it from the backup container (which is on the Compose network). `restore` calls `restic restore` and accepts extra restic options such as `--include`.

**Verify restores, not just snapshots.** Run `check` regularly and perform a full restore into staging before relying on production backups. Keys supplied only as environment variables (`PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY`) are **not** in the restic snapshot; store them in a secrets manager. See [disaster recovery](../deployment/disaster-recovery.md) for a fresh-host restore and KEK guidance.

## Database migrations

Plexichat applies pending migrations on startup in version order; failed migrations prevent startup. The `database.migrations.auto_migrate` key exists in the defaults (`true`) but no code reads it, so setting it to `false` does not defer migrations: use the CLI for inspection, dry runs and manual applies. Details are in [migration management](../migrations.md) and the [migration reference](../migration-reference.md).

### Run and inspect

```bash
# From the project root (source install)
python main.py migrate-db
python main.py migrate-db --dry-run

# Module CLI: list, apply, validate, roll back one version
python -m src.core.migrations.cli list_migrations
python -m src.core.migrations.cli apply_migrations
python -m src.core.migrations.cli apply_migrations --dry-run
python -m src.core.migrations.cli validate_migrations
python -m src.core.migrations.cli rollback_migration 001

# Docker (service name from the Compose stack)
docker compose exec backend python -m src.core.migrations.cli list_migrations
docker compose exec backend python main.py migrate-db --dry-run
```

`migrate-db` prints applied/pending counts, applies pending versions, and exits `0` on success or `1` on failure; `--dry-run` lists what would be applied without writing changes. State lives in database tables (`migrations_history`, `migration_logs`, `migration_uptime`, `emergency_override_tokens`, `migration_lock`), not in the filesystem, and already-applied versions are skipped, so re-running is safe. Concurrency is guarded by `migration_lock`.

### Safety notes

- Back up first, especially before an irreversible migration: `docker exec plexichat-backup-1 /scripts/backup.sh run`.
- Each migration has a recorded checksum; a changed file blocks the run unless a valid emergency override token (`EMERGENCY_MIGRATION_OVERRIDE`, minted by `POST /api/v1/admin/migrations/emergency-override`) is consumed. Do not delete rows from `migrations_history` to skip a version.
- Irreversible migrations honour `database.migrations.irreversible_migration_delay_days` (default `7`) via an uptime gate. There is no `migrations.minimum_uptime_hours` key.
- Destructive rollback of migration `000` is refused unless `MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK=1` and should only be used on disposable databases.
- A "gap in applied migration versions" warning is informational. A gap between *pending* versions is an error unless the missing version is already applied; `031_custom_status_bridge.py` is a no-op that keeps the pruned custom-status sequence contiguous.
- Moving from SQLite to PostgreSQL is a separate procedure: see [Migrate a SQLite database to PostgreSQL](../deployment/postgres-migration.md) and `src/core/migrations/README.md` (`python -m src.core.migrations.cli migrate_to_postgres --sqlite-path data/plexichat.db`).

## Automatic maintenance sweeps

Several retention tasks run as background loops from the app lifespan, so they do not depend on request traffic (`src/api/media_maintenance.py`, `src/api/telemetry_maintenance.py`):

- Chunked-upload sessions: expired sessions and their temp files are reaped by `media_maintenance_sweep_loop`; interval from `media.chunked_upload.cleanup_interval` (code default 300 s, clamped to 30–86400 s).
- DM-spam events: pruned by `antispam.event_retention_hours` (code default 168 h).
- Telemetry: rows older than `telemetry.retention_days` (code default 30) are deleted by `telemetry_retention_sweep_loop`; interval from `telemetry.retention_sweep_interval_seconds` (code default 3600 s, clamped to 60–86400 s).
- Webhook retry-queue cleanup piggybacks on the delivery worker cycle (see below), deliberately not duplicated here.

These are automatic; "maintenance" for an operator is verifying they run (log lines such as `Chunked-upload sweep removed ...` / `Telemetry retention sweep deleted ...`) and tuning the knobs in [configuration](../configuration.md) / [default configuration](../default-config.md) when retention needs to change.

## Monitor webhook delivery retries

Outbound webhook deliveries are persisted and retried; they are not fire-and-forget (`src/core/webhooks/retry.py`, `src/core/webhooks/delivery.py`, `src/api/routes/webhooks.py`).

### How retries work

- A failed first attempt (non-`2xx` response or transport error) is written to `webhook_retry_queue` with status `pending` and an immediate `next_retry_at`.
- `WebhookDeliveryJob` (a daemon thread started by `src/server/initializer.py`) drains due rows every `webhooks.delivery_interval_seconds` (default `30`; `<= 0` disables it; capped at 86400). Concurrency is `webhooks.delivery_concurrency` (default `8`, capped at `16`). Each cycle also reaps expired rows.
- Backoff is `BASE_DELAY_MS` (1000 ms) doubled per attempt and capped at `MAX_DELAY_MS` (60000 ms), plus up to `JITTER_MS` (500 ms) of random jitter. The retry budget is the code constant `MAX_RETRIES = 5` (stored per row as `max_attempts`); there is **no** `webhooks.max_retries` config key. A delivery that exhausts its budget, or passes the 24-hour `RETRY_WINDOW_MS`, moves to `status = 'dead_letter'` and is no longer retried automatically.
- Successful deliveries become `status = 'delivered'` with the HTTP status recorded. Delivered and dead-letter rows are deleted after the 24-hour window; stale `delivering` claims are reclaimed as `pending`.

### What to watch

`GET /api/v1/admin/dashboard` (requires `metrics.read` plus host restriction) reports `webhook_retries_pending`, `webhook_retries_retrying`, and `webhook_retries_dead_letter` from `webhook_retry_queue`. Delivery cycles also log `Webhook delivery cycle: N due, X delivered, Y failed`.

| Signal | Interpretation |
|---|---|
| Growing `webhook_retries_pending` / `retrying` | Throughput problem or a slow/dead downstream endpoint; check `delivery_interval_seconds` and the endpoint. |
| Growing `webhook_retries_dead_letter` | A downstream endpoint is persistently rejecting deliveries (`4xx`/`5xx`) or is unreachable; fix the receiver. |

Inspect individual rows with `last_error` and `response_status` in `webhook_retry_queue`. Dead-letter rows can be requeued with `WebhookRetryQueue.retry_dead_letter(retry_id)`; stale signing headers are stripped and the delivery worker re-signs with a fresh timestamp. See the [webhooks API guide](../api/webhooks.md) for webhook management.

## Monitor performance

### Signals

- **System:** CPU, memory, disk, network I/O.
- **Application:** response time (p50/p95/p99), error rate, throughput, database query time, cache hit rate. The admin dashboard includes per-endpoint telemetry stats (count, average/min/max/p50/p95/p99 response time, error rate/count, average queries and query time) from `telemetry.get_endpoint_stats(hours=24)`.
- **Business:** active users, message volume, growth.

Pick thresholds from your own SLO. Example starting points (tune them): response-time p95 under 500 ms, error rate under 1%, CPU/memory under 80%, disk under 70%. These are targets, not values enforced by the server.

### Tools and tuning

- Use system monitoring plus log aggregation, APM, and database monitoring; see [performance tuning](../performance.md) and [deployment overview](../deployment/overview.md).
- Database: optimize indexes and queries, tune the connection pool, review caching.
- Application/infrastructure: improve caching, configure load balancing, right-size servers, use a CDN where appropriate. When running multiple backend replicas, Valkey is required for cross-worker events, sessions, and rate limiting — see the scaling notes in the [Docker stack README](../../docker/README.md).

## Security operations

- **Daily:** review failed logins, new admin accounts and permission changes, and unusual activity.
- **Weekly:** review security logs, run vulnerability scans, and verify access/compliance.
- **Monthly:** run a security audit, review policies, and rehearse incident response.
- Follow the [security guide](security.md) for hardening and the [RBAC guide](rbac.md) for role assignments.

For a security incident: prepare (team, channels, escalation), detect (alerts, logs, severity), respond (contain, eradicate, recover, document). Coordinate with the [disaster recovery](../deployment/disaster-recovery.md) scenario playbooks.

## Upgrade and roll back

See [versioning and updates](../deployment/versioning.md) for the version scheme, release flow, channels, and full upgrade notes.

### Before you upgrade

- Review release notes and breaking changes; test in staging.
- Back up the database, config, and media (`docker exec plexichat-backup-1 /scripts/backup.sh run`), and record the current version from `python main.py version` or `GET /api/v1/version`.
- Prepare a rollback plan and schedule a maintenance window.

### Upgrade

Source install (paths from `docs/deployment/versioning.md`):

```bash
sudo systemctl stop plexichat
cd /opt/plexichat
git stash
git pull origin main
source .venv/bin/activate
pip install --upgrade pip
pip install --require-hashes -r requirements/base.txt
python -m src.core.migrations.cli apply_migrations
sudo systemctl start plexichat
curl https://your-server.com/api/v1/version
```

Docker:

```bash
docker compose pull
docker compose down
# Update the compose file if the release notes list new variables.
docker compose up -d
docker compose exec backend python -m src.core.migrations.cli apply_migrations
docker compose exec backend curl -sf http://localhost:8000/api/v1/version
```

Verify afterwards: version endpoint, `/health` and `/api/v1/status`, admin panel errors, a test message, file upload, and WebSocket connectivity. Compare your `config/config.yaml` with the default reference and restart after changing environment variables.

### Roll back

- Source: stop the service, `git checkout <previous-commit-hash>`, restore the pre-update database backup, start, and validate.
- Docker: set the previous image tag in the compose file, `docker compose up -d`, and restore the database from backup if needed.
- Some migrations are irreversible and require the confirmation phrase `THE DATABASE IS BACKED UP` plus the `irreversible_migration_delay_days` gate; prefer a backup-based rollback over a schema rollback.

## Respond to incidents

| Severity | Meaning | Example |
|---|---|---|
| P1 — Critical | Outage, data loss, or breach | System down, confirmed compromise |
| P2 — High | Major functionality degraded | Significant performance impact |
| P3 — Medium | Minor functionality affected | Limited degradation |
| P4 — Low | Cosmetic or routine issue | Minimal user impact |

Process: detect and classify, contain, eradicate, recover, then run a post-mortem and update procedures. Notify the technical team immediately, give regular status updates, escalate when needed, and document communications. The [disaster recovery guide](../deployment/disaster-recovery.md) has detailed scenario playbooks and severity/response targets.

## Recover from disaster

The [disaster recovery guide](../deployment/disaster-recovery.md) defines the documented objectives (for example critical API/gateway RTO 4 h; database RPO 15 min, media 1 h, config 5 min) and covers failover, fresh-host restore, KEK handling, and restoration drills. In brief:

1. Assess damage and activate the recovery team.
2. Restore from the appropriate restic snapshot (`restore-db` for the database, `restore` for files) or fail over to a standby.
3. Verify integrity and functionality, then resume and monitor.
4. Test the plan quarterly and run a full drill annually; update this guide with lessons learned.

## Maintain this guide

Update this guide when procedures change, systems are added, contacts change, or an incident teaches a lesson. Review quarterly and perform a major revision annually. Record your own emergency and vendor contacts below — placeholders are intentional:

- Primary sysadmin: `[contact]`
- Secondary sysadmin: `[contact]`
- Management: `[contact]`
- Security team: `[contact]`
- Hosting / database / security vendor: `[contact]`
