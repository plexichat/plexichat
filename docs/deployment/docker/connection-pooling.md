# Database and Valkey connection pooling

Plexichat keeps a bounded set of database connections open and reuses them across requests instead of opening a fresh connection for every request. Valkey uses the same idea with its own pool. This page explains where pool settings come from, how the fleet-wide connection budget turns them into per-worker limits, and how to observe and tune a running deployment.

> All settings below are supplied in `.env` (start from `.env.example` at the repository root) and copied into the runtime config the backend loads from `/app/config/docker-config.yaml` (`PLEXICHAT_CONFIG` in `docker/docker-compose.yml`, bind-mounted from `./config`). Built-in defaults live in `src/config_defaults.py`; the environment-to-config mapping lives in `src/server/config_loader.py`.

## How a request gets a connection

1. At startup the backend creates a pool and opens `min_connections` connections eagerly.
2. A request checks a connection out of the pool; when it finishes, the connection is returned to the pool.
3. If every slot is checked out, the caller waits up to the resolved acquire timeout. If no connection becomes available, the pool raises `TimeoutError("... connection pool exhausted: no available connections ...")` instead of parking the request thread forever (see `src/core/database/core/connection.py`).
4. A checked-out connection that stays idle longer than `idle_reclaim_seconds` (5.0 s default) is reclaimed, so a leaked worker-thread connection cannot permanently consume a slot (see `src/core/database/engines/pool.py`).
5. On checkout, connections that exceeded `max_idle_time`, exceeded `max_connection_age_hours` (2.0 h default), failed the driver liveness check, or failed validation are evicted and replaced (see `src/core/database/core/connection.py`).

## Where settings come from

| Layer | File | Role |
| --- | --- | --- |
| Example values | `.env.example` | Starting values for local and Docker Compose use |
| Built-in fallback | `src/config_defaults.py` | Values used when config omits a key |
| Environment override | `src/server/config_loader.py` | Maps `DB_POOL_*` and `VALKEY_CONNECTION_POOL` into config |
| Runtime config | `/app/config/docker-config.yaml` inside the backend | File the running process reads (`PLEXICHAT_CONFIG`) |

Inspect the effective config in a running container:

```bash
docker compose exec backend grep -A 14 'connection_pool' /app/config/docker-config.yaml
```

## PostgreSQL pool settings

### Built-in defaults

`src/config_defaults.py` defines `database.connection_pool`:

| Key | Default | Meaning |
| --- | --- | --- |
| `min_connections` | `5` | Connections opened eagerly at pool creation |
| `max_connections` | `100` | Requested ceiling *per worker*; the fleet budget can lower it |
| `connect_timeout` | `10` | Seconds to wait for a connection (bounded to 0–300 s) |
| `idle_reclaim_seconds` | `5.0` | Reclaim a checked-out connection idle longer than this |

`.env.example` ships smaller development values: `DB_POOL_MIN_CONNECTIONS=5` and `DB_POOL_MAX_CONNECTIONS=20`.

### Environment variables

```bash
DB_POOL_MIN_CONNECTIONS=5
DB_POOL_MAX_CONNECTIONS=20
DB_POOL_CONNECT_TIMEOUT=10
DB_POOL_MAX_IDLE_TIME=300
DB_POOL_VALIDATION_INTERVAL=60
DB_POOL_ENABLE_VALIDATION=true
DB_POOL_VALIDATION_QUERY="SELECT 1"
```

* `DB_POOL_MIN_CONNECTIONS` and `DB_POOL_MAX_CONNECTIONS` map to `min_connections` and `max_connections`.
* `DB_POOL_CONNECT_TIMEOUT` maps to `connect_timeout`. `src/core/database/pool_budget.py` clamps it to 0–300 s; the PostgreSQL engine uses a 10 s default.
* `DB_POOL_MAX_IDLE_TIME` maps to `max_idle_time`: a connection idle longer than this is evicted on checkout. The manager's code fallback is `1800` s (30 min); `.env.example` sets `300` s.
* `DB_POOL_VALIDATION_INTERVAL` controls how often an idle connection is checked; its code default is `60` s, clamped to 1–86400 s.
* `DB_POOL_ENABLE_VALIDATION` defaults to `true`.
* `DB_POOL_VALIDATION_QUERY` is **allowlisted**. `src/server/config_loader.py` accepts only `SELECT 1`, `SELECT 1;`, or `SELECT version();`. Any other value is logged as blocked and replaced with `SELECT 1`, so a custom validation query will not take effect.

### The fleet-wide connection budget (important)

`docker compose up --scale backend=N` starts independent backend processes, each with its own pool. `src/core/database/pool_budget.py` therefore converts one fleet-wide ceiling into per-worker limits, so N replicas cannot open N × `max_connections` sockets against a PostgreSQL instance whose own `max_connections` defaults to 100:

```text
per_worker_max = min(configured_max, max(2, total_budget // replicas))
per_worker_min = min(configured_min, per_worker_max)
```

* `total_budget`: `DATABASE_TOTAL_CONNECTION_BUDGET` environment variable, or `connection_pool.total_connection_budget`, or the built-in `90` (leaves headroom for migrations, backup jobs and admin `psql` sessions).
* `replicas`: the first set of `BACKEND_REPLICAS`, `WEB_CONCURRENCY`, `UVICORN_WORKERS`, or `connection_pool.replicas`. `docker/docker-compose.yml` passes `BACKEND_REPLICAS: ${BACKEND_REPLICAS:-1}` to each backend. Valid range 1–64.
* `configured_max` / `configured_min`: the `max_connections` / `min_connections` values above, capped at 10000.

Example: with the default budget of 90 and three replicas, `90 // 3 = 30` connections per worker, so a requested `DB_POOL_MAX_CONNECTIONS=100` resolves to 30 per worker (90 total). Raising `DB_POOL_MAX_CONNECTIONS` beyond the budget will **not** raise the effective ceiling unless you also raise the total budget or run fewer replicas.

The startup log confirms the resolved values:

```text
Creating PostgreSQL connection pool (5-30) with timeout 10s
```

### Sizing guidance

Size the fleet budget first, then divide it among replicas:

| Concurrent users | Fleet budget | Replicas | Effective per-worker max |
| --- | --- | --- | --- |
| up to 10 | 90 (default) | 1 | 90 |
| 10–50 | 90 (default) | 3 | 30 |
| 50–200 | 90 (default) | 6 | 15 |
| over 200 | Raise PostgreSQL `max_connections`, then raise the budget | e.g. 6 | budget / 6 |

If one worker needs more connections, either reduce the replica count or raise PostgreSQL's `max_connections` **and** `DATABASE_TOTAL_CONNECTION_BUDGET` together; changing only one just moves the bottleneck.

## Valkey pool

Valkey connections are cheaper than PostgreSQL connections and are sized independently.

* `valkey.connection_pool.max_connections` defaults to `50` in `src/config_defaults.py`; `.env.example` sets `VALKEY_CONNECTION_POOL=50`.
* `valkey.connection_pool.timeout` defaults to `5`.
* `VALKEY_CONNECTION_POOL` overrides `max_connections` through `src/server/config_loader.py`.

```bash
VALKEY_CONNECTION_POOL=100
docker compose up -d
```

Count connected clients (the `connected_clients` field is in the `clients` section of `INFO`):

```bash
docker compose exec valkey sh -c \
  'REDISCLI_AUTH="$VALKEY_PASSWORD" redis-cli INFO clients | grep connected_clients'
```

## Observing pools in production

`src/core/database/engines/pool.py` exposes `get_pool_stats()` with `active_connections`, `idle_connections`, `total_connections`, `min_connections`, `max_connections`, `utilization_percent`, `wait_count`, `avg_wait_time`, `max_wait_time` and `wait_queue_depth`. `src/core/database/monitoring.py` logs a `Pool monitoring statistics ...` line periodically and warns when utilization exceeds `monitoring.alert_thresholds.db_pool_saturation_percent` (default `75`, configurable with `MONITORING_ALERT_DB_POOL_THRESHOLD`).

```bash
docker compose logs backend | grep -i 'pool\|utilization'
docker compose exec db sh -c \
  'psql -U "$POSTGRES_USER" -d "$POSTGRES_DBNAME" -c "SELECT count(*) FROM pg_stat_activity;"'
```

High-utilization warning example:

```text
High pool utilization detected utilization_percent=81.3 threshold=75
```

## Troubleshooting

| Symptom | Meaning | Action |
| --- | --- | --- |
| `connection pool exhausted: no available connections` | All slots busy past the acquire timeout | Lower concurrency, raise `DATABASE_TOTAL_CONNECTION_BUDGET` (and PostgreSQL `max_connections`), or optimize slow queries |
| `FATAL: too many connections for role ...` | Total sockets across replicas exceeded PostgreSQL `max_connections` | Reduce replicas or the budget, or raise PostgreSQL `max_connections`; a larger per-worker `max_connections` is clamped by the budget |
| `High pool utilization detected` | Utilization above the alert threshold | Check `MONITORING_ALERT_DB_POOL_THRESHOLD`, query latency and replica count |
| `Connection ... exceeded max idle time, evicting` | An idle or aged connection was recycled | Expected; raise `DB_POOL_MAX_IDLE_TIME` only if churn is high |
| Slow responses with low utilization | Validation or network latency | Check `DB_POOL_VALIDATION_INTERVAL` and `DB_POOL_CONNECT_TIMEOUT` |

After changing pool environment variables, recreate the backend so the loader re-reads them:

```bash
docker compose up -d --force-recreate backend
```

## Best practices

1. Treat `DATABASE_TOTAL_CONNECTION_BUDGET` as the real ceiling and size per-worker values from it.
2. Keep PostgreSQL's `max_connections` above the fleet budget to leave room for migrations and admin sessions.
3. Optimize slow queries before raising any pool size; long-running statements hold slots longest.
4. Scale `BACKEND_REPLICAS` deliberately: more replicas mean fewer connections each.
5. Keep validation enabled; only allowlisted validation queries are accepted.
6. Monitor `utilization_percent` and `wait_queue_depth`, not just active connections.

## Next steps

- [Configuration reference](configuration.md) — all configuration options
- [Service architecture](architecture.md) — how backend workers, PostgreSQL and Valkey fit together
- [Troubleshooting](troubleshooting.md) — broader deployment problems
- [Performance tuning](../../performance.md) — profiling and load testing
- [Deployment overview](../index.md) — choosing a deployment mode
