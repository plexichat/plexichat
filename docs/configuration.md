# Configuration

Plexichat loads a YAML or JSON file, deep-merges it over the defaults built by `src/config_defaults.py`, resolves `${VAR}` placeholders, applies environment overrides, and finally resolves every directory-producing value through `src/runtime_paths.py`. That last step anchors relative paths to platform directories rather than the process working directory and rejects any path that would land inside the source checkout.

The code is authoritative for this page:

- `src/config_defaults.py` (composed with `src/config_defaults_authentication.py` and `src/config_defaults_artifacts.py`) — default values.
- `src/server/config_loader.py` — file discovery and environment overrides.
- `src/cli/main.py` — commands and the shared startup sequence.
- `src/utils/common_utils/utils/config/core.py` and `src/utils/common_utils/utils/config/__init__.py` — parsing, interpolation, deep merge, writes, caching and reload.
- `src/utils/common_utils/utils/config/epoch.py` — the shared config epoch.
- `src/runtime_paths.py` — platform bases and the source-tree guard.
- `src/server/lifecycle.py` — `PlexichatServer.validate_config()`.
- `src/server/security_checks.py` — boot-time secret checks.

The complete set of default values is in the [Default configuration reference](default-config.md). The root `config.yaml` in the checkout is an artifacts-only example, not a complete configuration.

## Quick start

```sh
# 1. Create a complete default config in the user config directory (no-op if it exists)
python main.py create-config

# 2. Validate and initialise every module without binding a port
python main.py pre-flight

# 3. Start the server (auto-detected config) or pass an explicit file
python main.py start
python main.py --config /path/to/config.yaml start
```

`--config`, `--host` and `--port` are global options and must appear **before** the subcommand; when no subcommand is given, `start` is injected. See the [CLI overview](cli/overview.md).

Put only the keys you want to change in your file. The loader deep-merges it over the defaults, so a minimal file is valid:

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
    password: "${POSTGRES_PASSWORD}"   # no default: startup fails until set
valkey:
  enabled: true
  host: "${VALKEY_HOST:-localhost}"
  port: "${VALKEY_PORT:-6379}"
```

Startup then compares every default key with the loaded config: missing keys are logged as warnings, type mismatches raise an error that exits with status 1 unless `NO_STRICT_CONFIG=true`, and unknown keys (typos) abort startup in production but are only logged as warnings elsewhere.

## File format and bounded parsing

The loader selects the parser by file extension: `.yaml` and `.yml` use a bounded YAML safe loader, `.json` uses `json.loads`. Any other extension raises `Unsupported config format. Use .yaml, .yml, or .json`. An empty file is treated as an empty mapping.

To keep a tampered file from turning a config read into a CPU/memory denial of service, parsing is bounded:

- maximum size **2 MiB** (`MAX_CONFIG_BYTES`);
- maximum nesting depth **64** (`MAX_CONFIG_DEPTH`);
- maximum **50,000** nodes (`MAX_CONFIG_NODES`);
- YAML aliases and anchors are rejected.

Malformed input is fatal by default: `CRASH_ON_SINGLE` raises `ValueError: Config file is malformed: ...`. Two other policies exist in the utility (`CRASH_ON_MANY`, `IGNORE`), but the server uses the default.

## Discovery order

`--config PATH` on the command line wins, followed by `PLEXICHAT_CONFIG`. When neither is set, the first existing candidate wins:

| Order | Candidate | Notes |
| --- | --- | --- |
| 1 | `<user config dir>/config.yaml` | Auto-detected user file. |
| 2 | `/etc/plexichat/config.yaml` | Read-only system config, searched on Linux only. |
| 3 | `<project_root>/config/config.yaml` | Development fallback in the checkout. |

If none exists, the user config path is chosen and written with the defaults. The write is atomic: a unique temporary file is created in the destination directory and renamed over the target with `os.replace`, so a crash or a symlink at the target cannot corrupt it.

`create-config` writes only to the user config directory; it never writes to `/etc` or to the checkout and is a no-op if the file already exists.

### Platform directories

On a fresh Linux install the XDG Base Directory Specification is used. An existing `~/.plexichat` keeps its historic layout (with a one-time deprecation warning), and macOS and Windows always use that legacy layout.

| Purpose | Fresh Linux | Legacy / macOS / Windows | Override |
| --- | --- | --- | --- |
| Config | `$XDG_CONFIG_HOME/plexichat` (fallback `~/.config/plexichat`) | `~/.plexichat/config` | `PLEXICHAT_CONFIG_DIR` |
| Data | `$XDG_DATA_HOME/plexichat` (fallback `~/.local/share/plexichat`) | `~/.plexichat/data` | `PLEXICHAT_DATA_DIR` |
| Logs | `$XDG_STATE_HOME/plexichat/logs` (fallback `~/.local/state/plexichat/logs`) | `~/.plexichat/logs` | — |
| Cache / temp | `$XDG_CACHE_HOME/plexichat` (fallback `~/.cache/plexichat`) | `~/.plexichat/temp` | — |

`src/runtime_paths.py` is the single resolver for these bases. At startup the server creates the config, data, `data/media`, logs and temp directories from it.

## Precedence

From lowest to highest:

1. **Built-in defaults** — `get_default_config()` in `src/config_defaults.py`.
2. **Config file** — deep-merged over the defaults.
3. **Interpolated values** — `${VAR}` / `${VAR:-default}` in file strings, resolved during load and coerced to the type of the corresponding default.
4. **Environment overrides** — applied by `setup_config()` after the file is loaded, using `config.set()` so the effective values are written back to the config file on startup. These run on the auto-detected path; an explicit `--config` / `PLEXICHAT_CONFIG` file is loaded directly without this override pass.
5. **Bind address** — `--host` / `--port` beat `HOST` / `PORT`, which beat `server.host` / `server.port` in the file, which beat `127.0.0.1:8000`.

Unknown keys never take effect: outside production they are ignored with a warning, and in production validation rejects them so a typo cannot silently no-op. The effective configuration is always the merged default set.

### Deep merge and security allowlists

Dictionaries merge recursively and scalars from the file replace defaults. String lists are concatenated with duplicates removed in order; typed scalar lists (for example `ports: [1, 2]`) are replaced.

Because concatenation would silently re-add broad defaults, these security allowlists are restored verbatim from the raw file after the merge (and after every reload), so narrowing a list is respected:

- `api.cors_origins`
- `api.cors_allow_methods`
- `api.cors_allow_headers`
- `embeds.url_preview.allowed_schemes`
- `admin_ui.host_restriction.allowed_hosts`

Interpolation still applies to their entries. When a key is absent from the file, the merged defaults are used.

## Directory values and the source-tree guard

After loading, `harden_loaded_config()` resolves and guards every known directory-producing key in place:

| Key(s) | Resolved against |
| --- | --- |
| `media.data_dir`, `media.media_dir`, `media.local_path`, `database.path`, `plexisum.storage_dir` | Data base |
| `media.logs_dir` | Logs base |
| `media.temp_dir` | Cache base |
| `tls.cert_path`, `tls.key_path`, `tls.path` | Config base |

Absolute values (including a leading `~`) are kept; relative values are joined to the key's platform base, never to the current working directory. The result is checked by `guard_path()`: a path inside a Git worktree or this checkout's `src` tree raises `RuntimePathError` naming the key, so configuration cannot redirect durable state or certificates into the repository. Generated defaults follow the same bases, for example `database.path` is `<data dir>/plexichat.db` and `tls.cert_path` is `<config dir>/certs/server.crt`.

## Interpolation and type coercion

Any string may contain `${VAR_NAME}` (required) or `${VAR_NAME:-default}` (optional); resolution recurses through dictionaries and lists.

| Form | Behaviour |
| --- | --- |
| `${VAR_NAME}` | Missing variable raises `Required environment variable 'VAR_NAME' is not set.` and startup fails. |
| `${VAR_NAME:-default}` | Uses `default` when the variable is unset. |

Only variable names are logged, never values; a fallback is logged at debug level.

Coercion is inferred from the default for the same key, so a quoted `port: "6379"` becomes an integer while a password such as `"12345"` stays a string:

- integer defaults: `"5432"` → `5432`;
- float defaults: `"0.5"` → `0.5`;
- boolean defaults: `true`, `1`, `yes`, `on` → `true`; `false`, `0`, `no`, `off` → `false`;
- string (or untyped) defaults: the value stays a string.

Plain file strings are coerced the same way when a typed default exists; without one they stay strings.

## Environment variables

### Bootstrap and process-level

These are read outside the config file's interpolation layer:

| Variable | Purpose |
| --- | --- |
| `PLEXICHAT_CONFIG` | Explicit config file path. |
| `PLEXICHAT_CONFIG_OVERLAY` | Per-node overlay file merged over the base config; defaults to `<config dir>/node.yaml` when that exists. |
| `PLEXICHAT_CONFIG_SOURCE` | Set to `valkey` to overlay the authoritative config snapshot from Valkey. |
| `PLEXICHAT_CONFIG_SNAPSHOT_SIGN_KEY` | HMAC key used to verify the Valkey config snapshot; when unset the signature is not checked. |
| `PLEXICHAT_CONFIG_DIR`, `PLEXICHAT_DATA_DIR` | Override the platform config and data bases. |
| `BACKEND_REPLICAS` | Backend replica count; divides the fleet-wide PostgreSQL connection budget and warns when scaling without Valkey. |
| `HOST`, `PORT` | Bind address/port; overridden by `--host` / `--port`. |
| `NO_STRICT_CONFIG` | `true` continues startup after a type-validation failure (not recommended in production). |
| `PLEXICHAT_ALLOW_INSECURE_SECRETS` | Explicit dev-only bypass of the production secret check; logged loudly when used. |
| `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY` | Encryption keys consumed during bootstrap and checked for placeholder values at boot. |
| `PLEXICHAT_WORKER_ID`, `PLEXICHAT_DATACENTER_ID` | Explicit Snowflake node ids for distributed workers. |
| `PLEXICHAT_GITLAB_TOKEN` | Default value of `static_client.git_lab.private_token_env`. |
| `PLEXICHAT_HSM_PIN` | Default value of `encryption.hsm.pin_env`. |

### Overrides applied by `config_loader.py`

Empty values are ignored, except for `VALKEY_ENABLED`, `SEARCH_ENABLED` and `SEARCH_WRITE_TIME_INDEXING`, where an empty value sets `false`. Boolean overrides are true only for `true`, `1` or `yes` (case-insensitive); invalid integers are logged and ignored.

| Area | Variables | Effect |
| --- | --- | --- |
| Database URL | `DATABASE_URL` | `postgres://` / `postgresql://` populates `database.postgres` (host, port, user, password, dbname, sslmode; `?sslmode=` is honoured); `sqlite:///PATH` sets `database.type=sqlite` and `database.path`. Takes precedence over the individual `POSTGRES_*` variables. |
| PostgreSQL | `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DBNAME`, `POSTGRES_SSLMODE` | Port must be 1–65535. |
| DB pool | `DB_POOL_MIN_CONNECTIONS`, `DB_POOL_MAX_CONNECTIONS`, `DB_POOL_CONNECT_TIMEOUT`, `DB_POOL_MAX_IDLE_TIME`, `DB_POOL_VALIDATION_INTERVAL`, `DB_POOL_ENABLE_VALIDATION`, `DB_POOL_VALIDATION_QUERY` | Integers, with 0 as the lower bound where applicable. The validation query is restricted to `SELECT 1`, `SELECT 1;` or `SELECT version();`. |
| Monitoring | `MONITORING_ENABLED`, `MONITORING_LOG_INTERVAL`, `MONITORING_METRICS_ENABLED` | Booleans / integers. |
| Alert thresholds | `MONITORING_ALERT_CPU_THRESHOLD`, `MONITORING_ALERT_MEMORY_THRESHOLD`, `MONITORING_ALERT_DB_POOL_THRESHOLD`, `MONITORING_ALERT_QUERY_TIME_MS`, `MONITORING_ALERT_DB_ERRORS_PER_MINUTE`, `MONITORING_ALERT_API_RESPONSE_TIME_MS`, `MONITORING_ALERT_ERROR_RATE_PERCENT`, `MONITORING_ALERT_ACTIVE_CONNECTIONS` | Floats or integers matching `monitoring.alert_thresholds`. |
| Logging | `LOG_LEVEL` | Uppercased into `logging.level`. |
| Media scanner | `SCANNER_ENABLED`, `SCANNER_HOST`, `SCANNER_PORT` | `media.scanner_*`; port must be 1–65535. |
| Valkey | `VALKEY_ENABLED`, `VALKEY_HOST`, `VALKEY_PORT`, `VALKEY_DB`, `VALKEY_CONNECTION_POOL` | `VALKEY_CONNECTION_POOL` sets `valkey.connection_pool.max_connections`; port must be 1–65535. `VALKEY_PASSWORD` is consumed through its placeholder in the defaults. |
| Search | `SEARCH_BACKEND`, `SEARCH_ENABLED`, `SEARCH_RESULT_LIMIT`, `SEARCH_BATCH_SIZE`, `SEARCH_WRITE_TIME_INDEXING` | `sqlite` maps to `sqlite_fts5` and `es` to `elasticsearch`; limits 1–1000. |
| Meilisearch | `SEARCH_MEILISEARCH_HOST` / `MEILISEARCH_HOST`, `SEARCH_MEILISEARCH_API_KEY` / `MEILISEARCH_API_KEY` | Set `search.meilisearch.host` and `.api_key`. |
| Elasticsearch | `SEARCH_ELASTICSEARCH_HOSTS` / `ELASTICSEARCH_HOSTS` | Comma-separated hosts mapped to `search.elasticsearch.hosts`. |
| Object storage | `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_REGION`, `S3_ENDPOINT`, `S3_PUBLIC_URL` | Used by `${...}` placeholders under `media`. |

The root `.env.example` shows a deployment set of these variables; create `.env` under `umask 077` and keep it `chmod 600`.

## Writes, caching and reload

- **Atomic writes.** `config.set()` writes a unique temporary file in the same directory and renames it over the target with `os.replace()`. An existing file's mode is preserved; new files use an umask-derived mode.
- **Read cache.** `config.get()` caches by `(key, repr(default))`. A `set()` invalidates only that key's cached entries; a full reload clears the cache. `get_all()` refreshes and returns a deep copy.
- **Automatic reload.** Each read checks a version token made from the file's `mtime_ns` / size and the shared epoch. A changed token re-parses with the bounded parser, restores the explicit allowlists and clears the cache. To bound `stat()` cost the check runs at most once every 5 seconds. A malformed edit raises instead of caching a stale value.
- **Cross-worker propagation.** `config.set()` bumps the shared epoch (`plexichat:config:epoch` in Valkey when available, local increments otherwise), so sibling workers reload on their next read. A failed broadcast raises `ConfigEpochBroadcastError` rather than reporting a successful write with stale peers.
- **Subsystem snapshots.** The public capabilities response is memoised for 30 seconds (`clear_capabilities_snapshot_cache()` drops it); `get_api_config()` uses a versioned snapshot with a 5-second staleness ceiling (`clear_api_config_cache()` invalidates it).

## Validation, boot checks and CLI

`PlexichatServer.validate_config()` walks every default key: missing keys are warnings, type mismatches are errors. Unless `NO_STRICT_CONFIG=true`, an error exits with status 1.

Separately, `_check_security_keys()` runs before validation and warns about placeholder media signing keys, empty or placeholder Valkey passwords when Valkey is enabled, weak or placeholder PostgreSQL passwords, an empty TURN secret when TURN is configured, an auto-generated message key, and placeholder `PLEXICHAT_*` encryption-key values. A fresh placeholder `media.signing_key` is generated and persisted before that check. A boot counts as production when `application.environment` is `production`, or when running in a container without an explicit development/test environment; CI and self-test runs never do. In production with unresolved warnings the boot aborts unless `PLEXICHAT_ALLOW_INSECURE_SECRETS=true` is set, which is intended only as a temporary development override. See [Security best practices](security.md) and the [hardened deployment profile](deployment/hardened.md).

| Command | Effect |
| --- | --- |
| `python main.py pre-flight` | Run the full startup sequence (config, security checks, validation, utilities, modules, app) and exit without binding a port. |
| `python main.py create-config` | Write a complete default config if none exists in the user config directory. |
| `python main.py --config PATH start` | Start with an explicit config file. |
| `python main.py --host HOST --port PORT start` | Override the bind address for this run. |
| `python main.py self-test --status` | Read-only liveness checks; add `--base-url` to check a remote deployment. |
| `python main.py version` | Print the server version. |
| `python main.py rotate-secrets` | Regenerate and persist `applications.webhook_signature_secret`. |
| `python main.py migrate-db --dry-run` | Validate migrations without applying them. |
| `python main.py migrate-kek -h` | Show Key Encryption Key migration options. |

## Configuration sections

`get_default_config()` defines these top-level sections (exact keys and values are in the [Default configuration reference](default-config.md)):

| Section | Purpose |
| --- | --- |
| `application`, `server`, `logging` | Name/version/environment, bind host and port, log level and rotation. |
| `database`, `valkey` | SQLite/PostgreSQL settings and pooling; cache/session/pub-sub backend, pools and TTLs. |
| `authentication` | Accounts, password policy, sessions, TOTP, passkeys and DSAR defaults. |
| `api`, `websocket` | API prefix, CORS allowlists, trusted proxies, docs paths and warm-up; gateway heartbeat, compression and limits. |
| `messaging`, `storage`, `media` | Message/attachment limits and encryption; quotas; storage backend, size/type limits, processing, scanner and deduplication. |
| `rate_limiting`, `servers`, `user_features` | Global/user/IP/route limits; server and channel naming limits, events and templates; registration tiers and per-tier limits. |
| `voice`, `search`, `oauth` | SFU backend and STUN/TURN; search backend, indexing and discovery; state/PKCE parameters and provider credentials. |
| `encryption`, `monitoring`, `selftest` | Argon2/AES-GCM and Snowflake settings, key rotation and pepper; metrics and alert thresholds; self-test toggles. |
| `admin_ui`, `tls` | Admin path, host restriction, RBAC, approvals and audit; certificate/key paths and generation. |
| `email`, `presence`, `polls`, `emojis`, `stickers`, `soundboard`, `webhooks`, `automod`, `applications`, `bots` | Per-feature settings and credentials. |
| `artifacts`, `versioning`, `docs` | Artifacts/editor/whiteboard/voice-recording settings; minimum client version and update URL; runtime docs paths and rate limit. |
| `feedback`, `reports`, `avatars`, `embeds`, `transcript_export`, `telemetry`, `dsar`, `static_client` | Feedback and report toggles, avatar and embed limits, exports, telemetry, data-subject requests and the static-client updater. |

For how admin permissions are actually decided, see [Role-based access control](admin/rbac.md).

## Public runtime configuration

These endpoints return server state and client-safe constants only; they are not a way to read private configuration. They are mounted under the configured `api.api_prefix` (`/api/v1` by default):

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
| Voice (WebRTC signalling, SFU, STUN/TURN) | [Voice configuration](deployment/configuration/config-voice.md) |
| WebSocket gateway (heartbeat, compression, limits) | [WebSocket configuration](deployment/configuration/config-websocket.md) |
| Search (backends, indexing, discovery) | [Search configuration](deployment/configuration/config-search.md) |
| Rate limiting (global, user, IP, webhook) | [Rate limiting configuration](deployment/configuration/config-rate-limiting.md) |
| API and server (CORS, docs paths, TLS) | [API & server configuration](deployment/configuration/config-api.md) |
| Static client updater | [Static client configuration](deployment/configuration/config-static-client.md) |
| Docker deployment variables | [Docker configuration](deployment/docker/configuration.md) |
| Container stack overview | [Docker deployment](deployment/docker/index.md) |

## Safe practices

- Keep secrets out of version control: use environment variables or a secret manager rather than committing credentials.
- Narrow security allowlists explicitly in your file; the loader preserves your explicit values instead of restoring broad defaults.
- Keep directory values outside the checkout; the source-tree guard rejects values that would write into it.
- Validate with `python main.py pre-flight` before rollout and verify with the public capability/version/status endpoints.
- Review the relevant module guide before changing a critical setting, and never rely on `NO_STRICT_CONFIG` or `PLEXICHAT_ALLOW_INSECURE_SECRETS` in production.

## Related docs

- [Default configuration reference](default-config.md)
- [Getting started](getting-started.md)
- [Deployment guide](deployment/index.md)
- [Security best practices](security.md)
- [Performance guide](performance.md)
- [CLI overview](cli/overview.md)
