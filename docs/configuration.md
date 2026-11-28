# Configuration

Plexichat reads a YAML or JSON configuration file, deep-merges it over the
built-in defaults produced by `src/config_defaults.py`, resolves `${VAR}`
placeholders, and finally applies environment-variable overrides. This page
documents that pipeline: where the file comes from, which variables win, how
values are typed, and how changes are picked up at runtime.

For the full set of default values see the [default configuration
reference](default-config.md); for individual settings see
[Module-specific guides](#module-specific-guides).

## Quick start

```sh
# 1. Generate a complete default file (no-op if one already exists)
python main.py create-config

# 2. Validate the configuration without binding a port
python main.py pre-flight

# 3. Start the server, optionally with an explicit config file
python main.py --config /path/to/config.yaml start
```

`create-config` writes `~/.plexichat/config/config.yaml` and falls back to
`<project_root>/config/config.yaml` only if the home directory is not
writable. Global options (`--config`, `--host`, `--port`) must appear before
the subcommand; with no subcommand, `start` is assumed.

You only need to put the keys you want to change in your file: the loader
deep-merges the file over the defaults. Validation checks that every default
key is still present and that its type matches the default; a type mismatch
aborts startup unless `NO_STRICT_CONFIG=true`.

## File format and location

### Supported formats

The loader accepts `.yaml`, `.yml`, and `.json` files (chosen by file
extension). Any other extension raises `Unsupported config format. Use
.yaml, .yml, or .json`. Files are parsed with a bounded safe YAML/JSON loader:

- maximum size 2 MiB (`MAX_CONFIG_BYTES`),
- maximum nesting depth 64 (`MAX_CONFIG_DEPTH`),
- maximum 50,000 nodes (`MAX_CONFIG_NODES`),
- YAML aliases/anchors are rejected.

Parse errors are fatal by default (`CRASH_ON_SINGLE` raises `ValueError:
Config file is malformed: ...`).

Example `config.yaml`:

```yaml
server:
  host: "0.0.0.0"
  port: 8000
api:
  api_prefix: "/api/v1"
  cors_origins:
    - "https://app.example.com"
database:
  type: postgres
  postgres:
    host: "${POSTGRES_HOST:-localhost}"
    port: "${POSTGRES_PORT:-5432}"
    password: "${POSTGRES_PASSWORD}"   # required at startup
valkey:
  enabled: true
  host: "${VALKEY_HOST:-localhost}"
  port: "${VALKEY_PORT:-6379}"
```

### Discovery order

The first available location wins:

| Order | Source | Behaviour |
| --- | --- | --- |
| 1 | `--config PATH` | Explicit file from the command line. |
| 2 | `PLEXICHAT_CONFIG` | Explicit file from the environment. |
| 3 | `~/.plexichat/config/config.yaml` | Auto-detected home path (checked first). |
| 4 | `<project_root>/config/config.yaml` | Auto-detected project path (checked second). |
| 5 | Home path + built-in defaults | If neither file exists, the home path is used and the file is created with the defaults. |

At startup the CLI also creates `~/.plexichat/{data,logs,media,temp,config}`.
If a config file is missing, `ConfigLoader` writes the defaults to the chosen
path atomically (temp file plus `os.replace`) and logs a warning, then
continues with those defaults.

> Note: the `config.yaml` checked into the repository is a minimal artifacts
> example, not the complete default file. `src/config_defaults.py` is the
> authoritative source of defaults.

## Precedence

From lowest to highest:

1. **Built-in defaults** — `get_default_config()` in `src/config_defaults.py`
   (plus `src/config_defaults_authentication.py` and
   `src/config_defaults_artifacts.py`).
2. **Config file** — deep-merged over the defaults.
3. **Interpolated values** — `${VAR}` / `${VAR:-default}` in file strings are
   resolved during load, with type coercion from the corresponding default.
4. **Environment overrides** — `_apply_env_overrides()` in
   `src/server/config_loader.py` patches sections after the file is loaded and
   wins over file values.
5. **CLI overrides for the bind address** — `--host` / `--port` win over the
   `HOST` / `PORT` environment variables, which win over `server.host` /
   `server.port` in the file, which win over `127.0.0.1:8000`.

Because the overrides are written with `config.set()`, the effective values
are persisted back to the config file on startup.

### Security allowlists are an exception to deep merging

`ConfigLoader._deep_merge()` concatenates and de-duplicates string lists, so a
partial list in your file normally inherits the default entries. For the
security allowlists below, the explicit file value is restored verbatim after
the merge (and after every reload), so narrowing a list cannot silently widen
it again:

- `api.cors_origins`
- `api.cors_allow_methods`
- `api.cors_allow_headers`
- `embeds.url_preview.allowed_schemes`
- `admin_ui.host_restriction.allowed_hosts`

Typed scalar lists (for example `ports: [1, 2]`) are replaced, not
concatenated.

## Environment variables

### Interpolation in the config file

Any string can contain `${VAR_NAME}` (required) or `${VAR_NAME:-default}`
(optional). Resolution is recursive over dictionaries and lists.

| Form | Behaviour |
| --- | --- |
| `${VAR_NAME}` | Required. A missing variable raises `Required environment variable 'VAR_NAME' is not set.` and startup fails. |
| `${VAR_NAME:-default}` | Optional. Uses `default` when the variable is unset. |

The resolved value is logged by variable name only — never its value. Use of
a fallback is logged at debug level.

Type coercion is inferred from the default value for the same key:

- integer defaults: `"5432"` becomes `5432`;
- float defaults: `"0.5"` becomes `0.5`;
- boolean defaults: `"true"`, `"1"`, `"yes"`, `"on"` become `true`, and
  `"false"`, `"0"`, `"no"`, `"off"` become `false`;
- string (or untyped) defaults: the value stays a string, so a password such
  as `"12345"` is not turned into an integer.

Plain (non-interpolated) strings are also coerced when a typed default exists
(for example, quoted `port: "6379"` becomes an integer); without a typed
default they remain strings.

### Bootstrap and process-level variables

These are read outside the interpolation layer:

| Variable | Purpose |
| --- | --- |
| `PLEXICHAT_CONFIG` | Explicit config file path (see [Discovery order](#discovery-order)). |
| `HOST`, `PORT` | Server bind address/port; overridden by `--host` / `--port`, otherwise fall back to `server.host` / `server.port`. |
| `NO_STRICT_CONFIG` | Set to `"true"` to continue startup when config type validation fails (not recommended in production). |
| `PLEXICHAT_SYSTEM_KEY` | KEK / system encryption key used by vault initialisation. |
| `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY` | Additional encryption keys consumed during bootstrap. |
| `PLEXICHAT_WORKER_ID`, `PLEXICHAT_DATACENTER_ID` | Explicit 5-bit Snowflake ids (0-31; larger values are taken modulo 32). |
| `PLEXICHAT_GITLAB_TOKEN` | Default environment variable name for `static_client.git_lab.private_token_env`, used by the static-client updater. |
| `PLEXICHAT_HSM_PIN` | Default `encryption.hsm.pin_env`: environment variable holding the HSM PIN. |

### Startup overrides applied by `config_loader.py`

These are read from the process environment after the file is loaded. Empty
values are ignored; boolean overrides are true for `true`, `1`, or `yes`
(case-insensitive).

| Area | Variables | Notes |
| --- | --- | --- |
| Database URL | `DATABASE_URL` | `postgres://` / `postgresql://` populates `database.postgres` (host, port, user, password, dbname, sslmode; `?sslmode=...` is honoured); `sqlite:///PATH` sets `database.type=sqlite` and `database.path`. Takes precedence over the individual `POSTGRES_*` variables. |
| PostgreSQL | `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DBNAME`, `POSTGRES_SSLMODE` | Port must be 1-65535. |
| DB pool | `DB_POOL_MIN_CONNECTIONS`, `DB_POOL_MAX_CONNECTIONS`, `DB_POOL_CONNECT_TIMEOUT`, `DB_POOL_MAX_IDLE_TIME`, `DB_POOL_VALIDATION_INTERVAL`, `DB_POOL_ENABLE_VALIDATION`, `DB_POOL_VALIDATION_QUERY` | Integers (minimum 0 where bounded). `DB_POOL_VALIDATION_QUERY` is restricted to `SELECT 1`, `SELECT 1;`, or `SELECT version();`. |
| Monitoring | `MONITORING_ENABLED`, `MONITORING_LOG_INTERVAL`, `MONITORING_METRICS_ENABLED` | Booleans / integers. |
| Monitoring alerts | `MONITORING_ALERT_CPU_THRESHOLD`, `MONITORING_ALERT_MEMORY_THRESHOLD`, `MONITORING_ALERT_DB_POOL_THRESHOLD`, `MONITORING_ALERT_QUERY_TIME_MS`, `MONITORING_ALERT_DB_ERRORS_PER_MINUTE`, `MONITORING_ALERT_API_RESPONSE_TIME_MS`, `MONITORING_ALERT_ERROR_RATE_PERCENT`, `MONITORING_ALERT_ACTIVE_CONNECTIONS` | Floats or integers matching `monitoring.alert_thresholds`. |
| Logging | `LOG_LEVEL` | Uppercased into `logging.level`. |
| Media scanner | `SCANNER_ENABLED`, `SCANNER_HOST`, `SCANNER_PORT` | Port must be 1-65535. |
| Valkey | `VALKEY_ENABLED`, `VALKEY_PORT`, `VALKEY_DB`, `VALKEY_CONNECTION_POOL` | Port 1-65535; `VALKEY_CONNECTION_POOL` sets `valkey.connection_pool.max_connections`. `VALKEY_HOST` and `VALKEY_PASSWORD` are used through interpolation in the defaults. |
| Search | `SEARCH_BACKEND`, `SEARCH_ENABLED`, `SEARCH_RESULT_LIMIT`, `SEARCH_BATCH_SIZE`, `SEARCH_WRITE_TIME_INDEXING` | Backend must be one of `sqlite_fts5`, `sqlite`, `postgres`, `meilisearch`, `elasticsearch`, `es` (`sqlite` becomes `sqlite_fts5`, `es` becomes `elasticsearch`); limits 1-1000. |
| Meilisearch | `SEARCH_MEILISEARCH_HOST` / `MEILISEARCH_HOST`, `SEARCH_MEILISEARCH_API_KEY` / `MEILISEARCH_API_KEY` | Set `search.meilisearch.host` / `.api_key`. |
| Elasticsearch | `SEARCH_ELASTICSEARCH_HOSTS` / `ELASTICSEARCH_HOSTS` | Comma-separated list mapped to `search.elasticsearch.hosts`. |
| Object storage | `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_REGION`, `S3_ENDPOINT`, `S3_PUBLIC_URL` | Used by `${...}` placeholders under `media`. |

Invalid integer values are logged as warnings and ignored; boolean override
values other than `true` / `1` / `yes` are treated as false. The
Docker-oriented `.env.example` in the repository root shows a complete
deployment set of these variables.

## Configuration sections

`get_default_config()` defines the following top-level sections (all are
present in a generated config; the table summarises their purpose):

| Section | Purpose |
| --- | --- |
| `application` | Application name, version, environment. |
| `server` | Bind host, port, reload flag. |
| `logging` | Log level, rotation, exception detail. |
| `database` | SQLite/PostgreSQL backend, connection pool, monitoring, migrations. |
| `valkey` | Cache/session/pub-sub backend, connection pool and TTLs. |
| `authentication` | Accounts, password policy, sessions, TOTP, passkeys, DSAR and email validation defaults. |
| `api` | API prefix, docs paths, CORS allowlists, trusted proxies, worker threads. |
| `websocket` | Heartbeat, session timeout, message/compression limits, per-user connections. |
| `messaging` | Message/attachment limits and message encryption. |
| `storage` | Quotas and reservation TTL. |
| `media` | Storage backend, size/type limits, image/video processing, scanner, proxy, deduplication. |
| `rate_limiting` | Global/user/IP/route limits, bot and webhook multipliers. |
| `servers` | Server/channel/role naming limits, events, onboarding, templates. |
| `user_features` | Registration, tiers and per-tier rate/feature limits. |
| `voice` | SFU backend, STUN/TURN, ICE and acoustic-defence settings. |
| `search` | Backend, result/batch limits, write-time indexing, discovery. |
| `oauth` | State/PKCE parameters and Google/GitHub/Microsoft credentials. |
| `encryption` | Argon2/AES-GCM parameters, Snowflake epoch/ids, key rotation, pepper, HSM/TPM. |
| `monitoring` | Metrics, log interval, alert thresholds. |
| `selftest` | Self-test toggles, journal path, test user. |
| `admin_ui` | Admin panel path, OTP, sessions, host restrictions, RBAC, approvals, audit. |
| `tls` | Server certificate/key paths and generation options. |
| `email` | SMTP host/port/user, sender address, TLS. |
| `presence`, `polls`, `emojis`, `stickers`, `soundboard`, `webhooks`, `automod`, `applications`, `bots` | Per-feature limits, rules and credentials. |
| `artifacts` | Artifacts, editor/whiteboard and voice-recording configuration. |
| `versioning`, `docs` | Minimum supported version, update URL, runtime docs paths/theme/rate limit. |
| `feedback`, `reports`, `avatars`, `embeds`, `transcript_export`, `telemetry`, `dsar`, `static_client` | Feedback/report toggles, avatar and embed limits, exports, telemetry, data-subject requests, static client updater. |

The per-area guides under [Module-specific guides](#module-specific-guides)
cover the settings most commonly changed.

## Deep merge, writes, and reload behaviour

- **Deep merge.** Dictionaries are merged recursively; scalar values from the
  file replace defaults. String lists are concatenated with duplicates
  removed while preserving order, except for typed scalar lists (which are
  replaced) and the explicit security allowlists listed above.
- **Atomic writes.** `config.set()` writes a unique temporary file in the same
  directory and renames it over the target with `os.replace()`. A crash
  mid-write leaves the previous file intact. New files are created the same
  way, with an umask-derived mode (or the existing file's mode preserved).
- **Hot-path cache.** `config.get()` caches results (keyed by key and default
  value). A `set()` invalidates only that key's cached entries; a full reload
  clears the whole cache. `config.get_all()` returns a deep copy.
- **Automatic reload.** Each `get()` compares a version token made from the
  file's `mtime_ns` / size and a process-wide shared config epoch
  (`plexichat:config:epoch` in Valkey when available, local increments
  otherwise). If the token changed, the loader re-parses the file, re-applies
  interpolation and explicit-allowlist restoration, and clears the cache. To
  bound `stat()` cost on the hot path, the check runs at most once every
  5 seconds (`refresh_max_age=5.0`). A malformed edit raises instead of
  caching a stale value (fail closed).
- **Cross-worker propagation.** `config.set()` bumps the shared epoch, so
  sibling workers (and other nodes sharing Valkey) reload on their next read
  instead of serving stale security flags or rate limits forever.
- **Subsystem caches.** Some components keep their own snapshot: the public
  capabilities response is memoised for 30 seconds
  (`clear_capabilities_snapshot_cache()` drops it), and `get_api_config()`
  uses a versioned snapshot with a 5-second staleness ceiling
  (`clear_api_config_cache()` invalidates it). Modules that read config only
  at construction may expose their own reload helper, for example
  `automod.reload_config()`.

## Validation and CLI commands

| Command | Effect |
| --- | --- |
| `python main.py pre-flight` | Runs the full startup sequence (config load and validation, security checks, utility setup, module init, app creation) and exits without binding a port. |
| `python main.py create-config` | Writes a complete default config if none exists. |
| `python main.py --config PATH start` | Start using an explicit config file. |
| `python main.py --host HOST --port PORT start` | Override the bind address/port for this run. |
| `python main.py self-test --status` | Read-only liveness checks; `--base-url` checks a remote deployment. |

`validate_config()` compares every key against its default: missing keys are
logged as warnings and type mismatches raise an error. Startup exits with
status 1 on a validation error unless `NO_STRICT_CONFIG=true`.

## Public runtime configuration

Do not expose private configuration to clients. These public endpoints return
server state and client-safe constants only. They are mounted under the
configured `api.api_prefix` (`/api/v1` by default):

- `GET /api/v1/capabilities`
- `GET /api/v1/version`
- `GET /api/v1/status`

## Module-specific guides

| Area | Guide |
| --- | --- |
| Authentication (password policy, sessions, 2FA) | [Authentication configuration](deployment/configuration/config-authentication.md) |
| Database (PostgreSQL/SQLite, pooling, migrations) | [Database configuration](deployment/configuration/config-database.md) |
| Email (SMTP, verification) | [Email configuration](deployment/configuration/config-email.md) |
| Embeds and URL previews | [Embed configuration](deployment/configuration/config-embeds.md) |
| Valkey (caching, sessions, pub/sub) | [Valkey configuration](deployment/configuration/config-valkey.md) |
| Media (uploads, storage backends) | [Media configuration](deployment/configuration/config-media.md) |
| Voice (WebRTC signaling, SFU, STUN/TURN) | [Voice configuration](deployment/configuration/config-voice.md) |
| WebSocket gateway (heartbeat, compression, limits) | [WebSocket configuration](deployment/configuration/config-websocket.md) |
| Search (backends, indexing, discovery) | [Search configuration](deployment/configuration/config-search.md) |
| Rate limiting (global, user, IP, webhook) | [Rate limiting configuration](deployment/configuration/config-rate-limiting.md) |
| API and server (CORS, docs paths, TLS) | [API & server configuration](deployment/configuration/config-api.md) |
| Static client updater | [Static client configuration](deployment/configuration/config-static-client.md) |
| Docker deployment variables | [Docker configuration](deployment/docker/configuration.md) |

## Safe practices

- Keep secrets out of version control: use environment variables or a secret
  manager. The repository's `.env.example` recommends creating `.env` under
  `umask 077` and keeping it `chmod 600`.
- Narrow security allowlists explicitly in your file; the loader preserves
  your explicit values instead of re-adding broad defaults.
- Validate changes with `python main.py pre-flight` before rollout and prefer
  the public capability/health endpoints for runtime verification.
- Review the relevant module-specific guide before changing a critical
  setting.

## Related docs

- [Default configuration reference](default-config.md)
- [Getting started](getting-started.md)
- [Deployment guide](deployment/index.md)
- [Security best practices](security.md)
- [Performance guide](performance.md)
- [CLI overview](cli/overview.md)

<!-- runtime-paths-authoritative -->
## Runtime paths and configuration discovery (authoritative)

Linux defaults follow the XDG Base Directory Specification: config
`$XDG_CONFIG_HOME/plexichat` (fallback `~/.config/plexichat`), data
`$XDG_DATA_HOME/plexichat` (fallback `~/.local/share/plexichat`), state/logs
`$XDG_STATE_HOME/plexichat/logs` (fallback `~/.local/state/plexichat/logs`),
and cache/temp `$XDG_CACHE_HOME/plexichat` (fallback `~/.cache/plexichat`).
macOS and Windows keep the historic home-based layout. If `~/.plexichat`
already exists, that install keeps its layout and logs a one-time warning
pointing at XDG.

Precedence: `--config` / `PLEXICHAT_CONFIG` (explicit) > user config >
`/etc/plexichat/config.yaml` (read-only system config, Linux only) >
`<checkout>/config/config.yaml` (development fallback) > built-in defaults.
`PLEXICHAT_CONFIG_DIR` and `PLEXICHAT_DATA_DIR` override the user config and
data bases. Relative directory-producing config values are anchored to those
bases, never to the process working directory. A value resolving inside the
source checkout (a `.git` ancestor, the repository root, or its `src` tree)
is rejected with an error naming the key; PlexiSum's dev opt-in resolves under
`<data-root>/dev`.

To migrate from `~/.plexichat`, move `config/config.yaml` and the `data`,
`logs`, `media`, `temp`, and `certs` directories into the XDG bases above,
then remove `~/.plexichat`.
