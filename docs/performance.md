# Performance tuning

This guide maps the performance-relevant settings in `config.yaml` to the code that reads them. Every key below exists in `src/config_defaults.py` (the `get_default_config()` function), and runtime code reads it through `utils.config`. Defaults are the values used when a key is absent — they are **not** capacity recommendations. Tune from measurements of your own workload, one subsystem at a time.

Before changing anything, read [How configuration is loaded](#how-configuration-is-loaded) and capture a baseline with the [measurement endpoints](#establish-a-baseline).

## How configuration is loaded

These details matter on hot paths and for security-sensitive settings.

- **Defaults are deep-merged with your file.** `ConfigLoader._deep_merge()` combines the built-in defaults with the loaded YAML/JSON. Scalar and dict values from your file win; string lists are deduplicated and concatenated. A short list of security allowlists — `api.cors_origins`, `api.cors_allow_methods`, `api.cors_allow_headers`, `embeds.url_preview.allowed_schemes`, and `admin_ui.host_restriction.allowed_hosts` — is restored verbatim from the raw file after the merge, so narrowing one does not silently re-add the broader defaults (`src/utils/common_utils/utils/config/__init__.py`).
- **Environment interpolation is supported.** `${VAR}` requires the variable to be set; `${VAR:-default}` falls back when it is not. Values are coerced to the type of the matching default, so a quoted `"6379"` becomes the integer `6379` when the default is an int. Strings with no `$` short-circuit the regex entirely in `ConfigLoader._resolve_value()` and `ConfigLoader._resolve_config()`.
- **`get()` is cached.** `ConfigLoader.get()` caches by `(key, repr(default))` with a sentinel that distinguishes a cached `None` from a miss. A full reload clears the whole cache; `set()` evicts only entries for the mutated key. Prefer `get()` over reaching into the raw dict.
- **Cross-worker freshness is bounded.** `_maybe_refresh()` compares file metadata (mtime and size) plus a shared `SharedConfigEpoch`, and reloads at most once per `refresh_max_age` (default `5.0` seconds). An admin write bumps the epoch, so sibling workers pick up the change on their next `get()`.
- **Writes are atomic.** `ConfigLoader._save_config()` writes a unique `mkstemp` file in the same directory and `os.replace()`s it over the target, preserving the existing file mode. A crash mid-write leaves the previous config intact. First-time config creation uses the same pattern.
- **`get_all()` returns a deep copy.** `utils.config.get_all()` deep-copies the loader state, so callers can mutate the result (for example to render a template) without corrupting live config.

Runnable example — read, write, and snapshot configuration at runtime:

```python
import utils.config as config

config.setup(config_path="config.yaml")              # once, at process start
pool = config.get("database.connection_pool", {})    # cached lookup
config.set("websocket.compression_enabled", False)   # atomic write + targeted cache eviction
snapshot = config.get_all()                          # safe to mutate
```

Source: `src/utils/common_utils/utils/config/__init__.py`, `src/utils/common_utils/utils/config/core.py`, `src/utils/common_utils/utils/config/epoch.py`.

## Establish a baseline

Use these endpoints to compare behaviour before and after a change. They are deliberately cheap and do not depend on background jobs:

- `GET /health` — detailed probe. The root handler in `src/api/app.py` calls the same `health_check()` function as the prefixed route, so both return the same payload (with `Cache-Control: no-store` on the root form). Advisory fields such as events and cross-worker listener metrics are included when available; a failure in an advisory probe does not by itself mark the process unhealthy (`src/api/routes/health.py`).
- `GET /api/v1/ready` — minimal readiness probe that returns `{"status":"ready"}` (`src/api/routes/health.py`).
- `GET /api/v1/version` — build/version compatibility data (`src/api/routes/version.py`).
- `GET /api/v1/status` — availability and maintenance state (`src/api/routes/version.py`).
- `GET /api/v1/media/upload/sessions` — in-progress upload visibility (`src/api/routes/media.py`).
- `GET /api/v1/media/compression/status` — media-processing status (`src/api/routes/media.py`).

The API router is mounted at `config.api_prefix` (default `/api/v1`) in `src/api/app.py`, which is why the prefixed routes above live under `/api/v1`. The WebSocket gateway router is mounted separately, without that prefix.

```bash
curl -fsS http://127.0.0.1:8000/api/v1/ready
curl -fsS http://127.0.0.1:8000/api/v1/version
```

### Monitoring settings

```yaml
monitoring:
  enabled: true
  log_interval: 300
  metrics_enabled: true
  alert_thresholds:
    cpu_percent: 80
    memory_percent: 85
    db_pool_saturation_percent: 75
    query_time_ms: 5000
    db_errors_per_minute: 10
    api_response_time_ms: 2000
    error_rate_percent: 5
    active_connections: 1000
```

These are all keys in `src/config_defaults.py`. Treat the defaults as starting points and set thresholds from your own baseline.

## Message creation and event fanout

Message creation is the highest-throughput path: content encryption, a database write, search indexing, and WebSocket fanout can all be involved. These are the knobs that change that path:

- `messaging.encrypt_messages` (default `true`) — encrypt message content.
- `messaging.encrypt_attachments` (default `true`) — encrypt attachment payloads.
- `messaging.max_message_length` (default `4000`), `messaging.max_attachments_per_message` (default `10`), `messaging.max_attachment_size` (default `10485760`) — bound the work done per message.
- `search.write_time_indexing` (default `true`) — index on write versus batch reindexing.

```yaml
messaging:
  encrypt_messages: true
  encrypt_attachments: true
  max_message_length: 4000
  max_attachments_per_message: 10

search:
  write_time_indexing: true
```

Do not disable encryption to chase throughput unless your threat model explicitly permits it. If write amplification from indexing is the bottleneck, disable `search.write_time_indexing` and run a batch reindex instead, then measure again. All of these keys are defined in `src/config_defaults.py`.

## WebSocket gateway

Each online user holds a persistent connection. The gateway settings bound per-connection memory, message size, and heartbeat work:

- `websocket.heartbeat_interval_ms` (default `45000`) — heartbeat cadence.
- `websocket.session_timeout_ms` (default `60000`) — session expiry.
- `websocket.max_connections_per_user` (default `5`) — connections allowed per user.
- `websocket.rate_limit_per_minute` (default `120`) — inbound message rate.
- `websocket.max_message_size` (default `65536`) and `websocket.max_decompressed_size` (default `262144`) — frame and decompressed-buffer limits.
- `websocket.compression_enabled` (default `true`) — per-connection compression trades CPU and memory for bandwidth.
- `websocket.allowed_origins` (default `[]`) — origin gate; an explicit value is preserved after config merge.

```yaml
websocket:
  heartbeat_interval_ms: 45000
  session_timeout_ms: 60000
  max_connections_per_user: 5
  rate_limit_per_minute: 120
  max_message_size: 65536
  max_decompressed_size: 262144
  compression_enabled: true
```

Compression is the main memory/CPU trade-off on this path. If memory pressure shows up as connection count grows, turn `compression_enabled` off first and measure; longer heartbeat intervals reduce per-connection work but delay detection of dead peers. See [WebSocket configuration](deployment/configuration/config-websocket.md).

## Search and indexing

- `search.enabled` (default `true`).
- `search.backend` (default `sqlite_fts5`) — the shipped backend.
- `search.result_limit` (default `100`) — caps results per query.
- `search.batch_size` (default `100`) — reindexing batch size.
- `search.reindex_page_size` (default `200`) — paging during reindex.
- `search.write_time_indexing` (default `true`) — immediate versus batch indexing.

```yaml
search:
  enabled: true
  backend: "sqlite_fts5"
  result_limit: 100
  batch_size: 100
  reindex_page_size: 200
  write_time_indexing: true
```

Larger result limits and batch sizes do more work per operation. For bulk reindexing, raise `batch_size` and `reindex_page_size`, then return to the defaults for steady state. See [Search configuration](deployment/configuration/config-search.md).

## Media processing

Uploads can trigger virus scanning, image optimization, thumbnail generation, perceptual hashing, and deduplication. All of these keys are in `src/config_defaults.py`:

- `media.scanner_enabled` (default `false`) — ClamAV scanning; enable only with a dedicated scanner.
- `media.image_optimize` (default `true`) — optimization trades CPU for storage and bandwidth.
- `media.phash.enabled` (default `true`) — perceptual hashing adds per-upload work.
- `media.deduplication.enabled` (default `true`) — duplicate checks add per-upload I/O.
- `media.image_processing.max_dimension` (default `16384`) and `media.image_processing.max_pixels` (default `178956970`) — decompression-bomb guards; lower them if large images cause memory spikes.
- `media.video_processing.ffprobe_timeout` (default `30`) — metadata extraction timeout.
- `media.size_limits` and `media.allowed_types` — per-type size/type caps that also bound work.

```yaml
media:
  scanner_enabled: false
  image_optimize: true
  phash:
    enabled: true
  deduplication:
    enabled: true
  image_processing:
    max_dimension: 16384
    max_pixels: 178956970
  video_processing:
    ffprobe_timeout: 30
```

Keep optimization enabled for most deployments: the CPU cost is offset by smaller stored and transferred files. Disable hashing and deduplication on small private instances where duplicates are rare. The avatar pipeline consumes the same dimension/pixel guards from `avatars.max_dimension` and `avatars.max_pixels`.

## Database and connection pooling

Pool settings and the slow-query gate live under `database`:

- `database.type` (default `sqlite`), `database.path` — storage backend.
- `database.connection_pool.min_connections` (default `5`), `max_connections` (default `100`), `connect_timeout` (default `10`).
- `database.connection_pool.cache_size_kb` (default `-32000`), `mmap_size` (default `268435456`), `journal_size_limit` (default `67108864`), `temp_store` (default `MEMORY`), `idle_reclaim_seconds` (default `5.0`) — SQLite tuning knobs.
- `database.monitoring.slow_query_threshold_ms` (default `1000`) and `database.monitoring.alert_on_slow_queries` (default `true`) — the database-specific slow-query gate.

```yaml
database:
  type: "sqlite"
  connection_pool:
    min_connections: 5
    max_connections: 100
    connect_timeout: 10
  monitoring:
    slow_query_threshold_ms: 1000
    alert_on_slow_queries: true
```

There is a real `database.monitoring` block with `slow_query_threshold_ms`. The separate `monitoring.alert_thresholds.query_time_ms` (default `5000`) is an HTTP/request-side alert threshold, not a database setting. Setting an invented key such as `database.slow_query_threshold_ms` has no effect.

**SQLite.** `src/core/database/engines/sqlite.py` enables `PRAGMA journal_mode=WAL` for better read concurrency. SQLite serializes writes, so write contention is the usual reason to move to PostgreSQL.

**PostgreSQL.** Set `database.connection_pool.max_connections` with your PostgreSQL `max_connections` in mind. `src/core/database/pool_budget.py` enforces a fleet-wide ceiling: it detects replica count from `BACKEND_REPLICAS`, `WEB_CONCURRENCY`, `UVICORN_WORKERS`, or `connection_pool.replicas`, and divides a shared budget (`DATABASE_TOTAL_CONNECTION_BUDGET`, default `90`) across workers so N processes do not each open the full pool. Keep headroom for migrations, backups, and administrative sessions. See [Database configuration](deployment/configuration/config-database.md).

### Query cache and retries

`src/core/database/core/manager.py` and `src/core/database/core/execution.py` implement a small read cache:

- `fetch_one()` and `fetch_all()` cache results under a key built from the query and parameters, with a `1.0` second TTL (`_query_cache_ttl`).
- The cache is an `OrderedDict` capped at `100` entries (`_QUERY_CACHE_MAX`). Reads use `move_to_end()`; writes evict from the front with `popitem(last=False)`.
- Writes (`INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `DROP`, `CREATE`, `ALTER`) and transaction boundaries (`begin_transaction()`, `commit()`, `rollback()`) clear the cache under a lock, so a transaction never reads a snapshot taken before its boundary.
- Retries are limited to transport failures. `_is_connection_error()` matches phrases such as `connection refused`, `connection reset`, `connection closed`, `no connection`, `disconnected`, `broken pipe`, `lost connection`, and `database is locked`; it also treats `InterfaceError`, `DatabaseError` with a connection message, and `OperationalError` with a connection message as retryable. Schema errors (`no such column`, `no such table`, `no such index`, `no such view`, `duplicate column`, `already exists`) are deliberately not retried.

This cache is per instance and short-lived; it is not a substitute for Valkey or for fixing a slow query.

## Valkey and shared state

- `valkey.enabled` (default `false`).
- `valkey.connection_pool.timeout` (default `5`), `max_connections` (default `50`).
- `valkey.ttl.session` (default `1800`), `valkey.ttl.presence` (default `300`), `valkey.ttl.cache` (default `60`).
- `valkey.cache_max_items` (default `1000`).

```yaml
valkey:
  enabled: true
  connection_pool:
    timeout: 5
    max_connections: 50
  ttl:
    session: 1800
    presence: 300
    cache: 60
  cache_max_items: 1000
```

Without Valkey, session, presence, and rate-limit state lives in process memory. That is workable for a single worker but is not shared across workers and does not survive restarts. Enable Valkey when you run multiple workers, need session persistence across restarts, or need shared rate-limit counters. See [Valkey configuration](deployment/configuration/config-valkey.md).

### Rate-limit defaults

Rate-limit defaults are defined in `src/config_defaults.py` under `rate_limiting`; `src/core/ratelimit/config.py` keeps matching fallbacks so a missing key never enforces stale limits. The shipped values are:

- Global: `25000` requests per `60` seconds, burst `5000`.
- User: `10000` per `60` seconds, burst `2500`, hourly `300000`, daily `5000000`.
- IP: `5000` per `60` seconds, burst `1500`, hourly `150000`, daily `1000000`.

Change these under `rate_limiting.*`, not in the limiter module. See [Rate limiting configuration](deployment/configuration/config-rate-limiting.md).

## Worker processes

There is **no** `server.workers` key in `get_default_config()`. The number of server processes is chosen by your ASGI launcher (for example `--workers` or `WEB_CONCURRENCY`), while `src/core/database/pool_budget.py` reads `BACKEND_REPLICAS`, `WEB_CONCURRENCY`, `UVICORN_WORKERS`, or `connection_pool.replicas` to size each process's pool against the shared budget. Multiple processes require shared state (see [Valkey and shared state](#valkey-and-shared-state)); otherwise each worker keeps independent session, presence, and rate-limit state.

`api.max_worker_threads` (default `16`) bounds the thread pool available to the ASGI server for synchronous work; raise it only when blocking handlers are the measured bottleneck.

### API warm-up

`src/api/warmup.py` initializes the modules behind fan-out read endpoints after the server starts listening, so the first request does not pay for lazy module init and the first pooled database connection. Controlled by:

```yaml
api:
  warmup_enabled: true
  warmup_delay_seconds: 2.0
```

Setting `warmup_enabled: false` removes only this optimization; request paths still initialize on demand. See [API configuration](deployment/configuration/config-api.md).

## Logging overhead

All of these keys are in `src/config_defaults.py`:

```yaml
logging:
  level: "DEBUG"        # DEBUG in development; INFO or WARNING in production
  max_bytes: 10485760
  backup_count: 5
  zip_logs: true        # Zstd-compress rotated files
  rotate: true
  include_exception_details: false
```

In production use `INFO` or `WARNING`, keep `include_exception_details: false` so raw exception text is not written to logs, and leave rotation enabled to bound disk growth. `zip_logs` compresses rotated files with Zstd.

## Production baseline

A starting point using only keys that exist in `src/config_defaults.py`. Adjust each value against measurements:

```yaml
server:
  host: "127.0.0.1"
  port: 8000
  reload: false

logging:
  level: "INFO"
  rotate: true
  zip_logs: true
  include_exception_details: false

database:
  type: "postgres"
  connection_pool:
    min_connections: 5
    max_connections: 25
    connect_timeout: 10
  monitoring:
    slow_query_threshold_ms: 1000
    alert_on_slow_queries: true

valkey:
  enabled: true
  connection_pool:
    timeout: 5
    max_connections: 50

websocket:
  heartbeat_interval_ms: 60000
  compression_enabled: true
  max_message_size: 65536

search:
  backend: "sqlite_fts5"
  write_time_indexing: true
  result_limit: 100

messaging:
  encrypt_messages: true

media:
  scanner_enabled: false
  image_optimize: true

api:
  debug: false
  warmup_enabled: true

monitoring:
  enabled: true
  metrics_enabled: true
  alert_thresholds:
    query_time_ms: 5000
    db_pool_saturation_percent: 75
```

For a complete key-by-key reference, see [Default configuration reference](default-config.md).

## Source index

Claims in this guide were checked against these committed files:

- `src/config_defaults.py` — authoritative defaults for every key shown.
- `src/utils/common_utils/utils/config/__init__.py`, `core.py`, `epoch.py` — loading, caching, interpolation, atomic writes, and cross-worker freshness.
- `src/api/app.py`, `src/api/routes/health.py`, `src/api/routes/version.py`, `src/api/routes/media.py`, `src/api/warmup.py` — routes and warm-up.
- `src/core/database/core/execution.py`, `manager.py`, `src/core/database/engines/sqlite.py`, `pool_budget.py` — query cache, retries, WAL, and pool budgeting.
- `src/core/ratelimit/config.py` — rate-limit fallback alignment.

## Related documentation

- [Load testing and capacity](deployment/load-testing.md) — load-test scaffold and capacity guidance.
- [Database configuration](deployment/configuration/config-database.md) — PostgreSQL and SQLite setup and pooling.
- [Valkey configuration](deployment/configuration/config-valkey.md) — caching, session storage, and scaling.
- [WebSocket configuration](deployment/configuration/config-websocket.md) — gateway tuning for concurrent connections.
- [Search configuration](deployment/configuration/config-search.md) — search backend and indexing.
- [Rate limiting configuration](deployment/configuration/config-rate-limiting.md) — rate-limit tuning.
- [Default configuration reference](default-config.md) — complete configuration reference.
