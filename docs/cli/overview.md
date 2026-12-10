---
sidebar_position: 1
title: CLI Reference
description: Command-line interface reference for the Plexichat server
---

# Plexichat CLI reference

`python main.py` is the only supported server entry point. The repository-root
`main.py` is deliberately thin: it puts the project root and `src/` on
`sys.path`, then imports and calls `src.cli.main.main()`. All argument parsing,
dispatch, and startup logic lives in `src/cli/main.py`.

## Synopsis

```bash
python main.py [global-option ...] [subcommand] [subcommand-option ...]
```

- `python main.py --help` lists the subcommands; `python main.py <subcommand>
  --help` (or `-h`) shows the flags for one subcommand.
- Global options (`--config`, `--host`, `--port`) must appear **before** the
  subcommand.
- `_inject_default_subcommand()` appends `start` when no recognised subcommand
  token appears in argv, so `python main.py --config ci.yaml` is equivalent to
  `python main.py --config ci.yaml start`.
- A misspelled subcommand is handled by `_SuggestionParser`, which appends a
  `Did you mean '…'?` line built from `difflib.get_close_matches` (up to three
  suggestions).

### Global options

| Option | Effect |
|---|---|
| `--config PATH` | Load this YAML file. Highest precedence, ahead of `PLEXICHAT_CONFIG` and auto-detection. |
| `--host HOST` | Bind address override: `--host` → `HOST` → `server.host` (default `127.0.0.1`). |
| `--port PORT` | Bind port override (integer): `--port` → `PORT` → `server.port` (default `8000`). |

## Subcommands

| Subcommand | Purpose | Binds a port? |
|---|---|---|
| `start` | Start the API server (the default) | Yes |
| `pre-flight` | Run the complete startup sequence, then exit | No |
| `self-test` | Boot a local server, run the API self-test suite, then exit | Yes, except `--status --base-url` |
| `create-config` | Write a factory-default `config.yaml` | No |
| `version` | Print the version string | No |
| `rotate-secrets` | Rotate the webhook signature secret in the config file | No |
| `reset-admin-password` | Recreate the bootstrap admin with a fresh password | No |
| `migrate-db` | Apply pending database migrations | No |
| `migrate-kek` | Validate, migrate, or roll back keyrings | No |

## The shared startup sequence

`_run_startup()` in `src/cli/main.py` is used by `start`, `pre-flight`, and
`self-test`; `reset-admin-password` calls it with `check_port=False`. In order:

1. Create the runtime directories returned by `runtime_dirs()` in
   `src/runtime_paths.py`: config, data, media, logs, and temp. Each is passed
   through `guard_path()` and refused if it resolves inside the source checkout.
2. Resolve the config file: `--config` → `PLEXICHAT_CONFIG` → `setup_config()`
   auto-detection (user config → `/etc/plexichat/config.yaml` on Linux →
   `<checkout>/config/config.yaml`). The auto-detection path applies
   `_apply_env_overrides()` and `harden_loaded_config()`; with an explicit
   `--config` or `PLEXICHAT_CONFIG`, `_run_startup()` calls `config.setup()`
   and `harden_loaded_config()` directly, so `config_loader` environment
   overrides are not applied.
3. Resolve `host` and `port` from the CLI, the environment, or `server.*`.
4. Check that the port is free with `_check_port_available()`. This runs before
   logging is configured, so a conflict is reported directly on stderr as
   `Port <port> on <host> is already in use - cannot start` and exits `1`.
5. Configure logging with `setup_logging()`; `LOG_LEVEL` overrides
   `logging.level`.
6. Auto-generate a placeholder `media.signing_key` with
   `_ensure_media_signing_key()`, then run `_check_security_keys()`.
7. Call `server.validate_config()`; on failure exit `1` unless
   `NO_STRICT_CONFIG=true`.
8. Run `setup_utilities()`, then `initialize_modules()` to obtain the database
   and core modules.
9. Build the FastAPI application with `create_application()`, which serves REST
   endpoints under `/api/v1` and the WebSocket gateway at `/gateway`.

The function returns `(server, host, port, config_path)`.

## `start`

```bash
python main.py
python main.py start
python main.py --host 0.0.0.0 --port 8080 start
python main.py --config config/production.yaml start
```

`_cmd_start()` calls the startup sequence and then `server.run(host, port)`.
TLS is enabled by `tls.enabled` or `tls.auto_generate_self_signed`. If `run()`
returns a truthy restart request, the CLI re-executes itself with
`os.execv(sys.executable, [sys.executable] + sys.argv)`; otherwise it logs
`Server shutdown complete`.

## `pre-flight`

```bash
python main.py pre-flight
python main.py --config config/staging.yaml pre-flight
python main.py --config config/ci.yaml pre-flight || exit 1
```

Runs the same startup sequence, including the port-availability check, but
never serves requests. On success it logs:

```
Pre-flight checks passed: configuration is valid.
All modules initialized successfully. No port was bound.
The server is ready to start. Run 'python main.py start' to serve.
```

and exits `0`. Any startup failure exits `1`. The port check is still performed,
so a pre-flight aimed at an already occupied bind address fails.

## `self-test`

```bash
python main.py self-test
python main.py self-test --unlicensed
python main.py self-test --status
python main.py self-test --status --base-url https://example.com
python main.py self-test --purge-residue
```

`_cmd_self_test()` rejects two combinations before doing any work:

- `--base-url` without `--status` → `Error: --base-url requires --status`, exit `2`.
- `--purge-residue` together with `--status` → `Error: --purge-residue cannot be
  combined with --status`, exit `2`.

| Flag | Behavior |
|---|---|
| `--unlicensed` | Opt-in. Excludes license-gated endpoints such as `/api/v1/admin/plexijoin/*` from the run; never inferred from local license state. Without it those routes stay in the suite: a `403` from a license-gated route on a free install is recorded as an EXPECTED DENIAL, while a licensed install must answer `2xx`. |
| `--status` | Read-only liveness mode: four unauthenticated probes, no fixtures, no mutations, no test allowances. Without `--base-url` a local server is still booted and the checks run against it. |
| `--base-url URL` | Remote status target such as `https://example.com`. No local server is started and no application is initialized; the dependency-free probe in `src/cli/status_probe.py` performs the checks (only `src.core.webhooks.url_safety.redact_url` is imported, to strip credentials from the printed target). Valid only with `--status`. |
| `--purge-residue` | Run only the account-purge residue check: purge a throwaway account through the admin endpoint, then read the database back to prove its server, channel, conversation, and upload were removed. Opt-in because it deletes an account; never part of the default suite. See [Account-purge residue check](../admin/purge-residue-check.md). |

Status mode probes (all must return HTTP `200`; two also validate response
content):

| Check | Request | Extra condition |
|---|---|---|
| `status_health` | `GET /health` | — |
| `status_api` | `GET /api/v1/status` | `X-RateLimit-Limit` and `X-RateLimit-Remaining` headers present |
| `status_openapi` | `GET /openapi.json` | JSON body has a non-empty `paths` object |
| `status_version` | `GET /api/v1/version` | — |

In local mode, `handle_selftest()` sets `PLEXICHAT_SELF_TEST=1` (except in status
mode), starts `uvicorn` on `127.0.0.1`, polls `/health` for up to 20 seconds,
runs `SelfTestRunner.run_all()` (or `run_purge_residue()`), and tears everything
down on every exit path. Exit `0` means every check passed, `1` means a failure,
and `2` means an invalid flag combination.

## `create-config`

```bash
python main.py create-config
```

Writes `config.yaml` with `server.get_default_config()` into the first writable
directory from `writable_config_dirs()` — on a fresh Linux install
`$XDG_CONFIG_HOME/plexichat/config.yaml` (default
`~/.config/plexichat/config.yaml`), or `~/.plexichat/config/config.yaml` for a
legacy install. `/etc/plexichat` and the source checkout are never write
targets. If the file already exists, the command prints its path and makes no
changes.

## `version`

```bash
python main.py version
# Plexichat Server 1.0.0a245
```

Prints `Plexichat Server <VERSION>`, where `VERSION` is defined in
`src/server/lifecycle.py` and stamped into generated configs by
`src/config_defaults.py`.

## `rotate-secrets`

```bash
python main.py rotate-secrets
python main.py --config config/production.yaml rotate-secrets
```

Regenerates `applications.webhook_signature_secret` with
`secrets.token_hex(32)` and rewrites the resolved config file with the full
in-memory config. The path comes from `--config`, `PLEXICHAT_CONFIG`, or
auto-detection, in that order. Back the file up before rotating it in
production.

## `reset-admin-password`

```bash
python main.py reset-admin-password
```

Runs the startup sequence without the port check, then calls
`ensure_admin_user(db, force=True)` from `src/core/admin/auth`. With `force=True`
the existing `admin` row and its sessions and role assignments are deleted, a
fresh password is generated and hashed with Argon2id, and the new row is created
with `must_setup_otp=1`. The plaintext password is printed once and, unless
`PLEXICHAT_NO_SAVE_ADMIN_CREDENTIALS=1` is set, written atomically with mode
`0600` to `~/.plexichat/admin_credentials.txt`. OTP setup is required on the
first login with the new password.

## `migrate-db`

```bash
python main.py migrate-db
python main.py migrate-db --dry-run
```

Prints `Migration Status: <applied> applied, <pending> pending`, then applies
pending migrations and prints a summary. `--dry-run` prints
`DRY RUN: no changes will be made.` and simulates without writing. Exit `0` on
success, `1` on failure. Note that this handler calls `config.setup()` with
`<checkout>/config/config.yaml` directly; it does not consume `--config`,
`PLEXICHAT_CONFIG`, or the XDG config path. See [Migrations](../migrations.md).

## `migrate-kek`

```bash
# Validate all keyrings without changing anything
python main.py migrate-kek --kek-validate --kek-all

# Migrate one keyring from one KEK env var to another
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY \
  --kek-new-env PLEXICHAT_MESSAGE_KEY

# Migrate every keyring to one new KEK
python main.py migrate-kek --kek-all --kek-new-env PLEXICHAT_SYSTEM_KEY

# Roll a keyring back from its backup
python main.py migrate-kek --kek-rollback --kek-keyring message_keyring.json

# Dry run before a real migration
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY \
  --kek-new-env PLEXICHAT_MESSAGE_KEY \
  --kek-dry-run
```

| Option | Effect |
|---|---|
| `--kek-keyring FILE` | Keyring to act on, e.g. `message_keyring.json`. |
| `--kek-old-env VAR` | Environment variable holding the old KEK. |
| `--kek-new-env VAR` | Environment variable holding the new KEK; required by `--kek-all`. |
| `--kek-all` | Process all keyrings. |
| `--kek-validate` | Check decryptability without changing files. |
| `--kek-rollback` | Restore a keyring from its backup. |
| `--kek-force` | Continue even when validation fails. |
| `--kek-dry-run` | Simulate without writing. |

`handle_migrate_kek()` in `src/cli/migrate_kek.py` validates combinations in
this order: `--kek-validate` (honours `--kek-all`), `--kek-rollback` (requires
`--kek-keyring`), `--kek-all` (requires `--kek-new-env`), then `--kek-keyring`
(requires both `--kek-old-env` and `--kek-new-env`). Invalid or missing
combinations print an error and exit `1`; every delegated operation exits `0` on
success and `1` on failure. Known keyrings are `system_keyring.json`,
`message_keyring.json`, and `file_keyring.json`, backed by
`PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, and `PLEXICHAT_MEDIA_KEY`. See
[Keyrings](../keyrings.md).

## Runtime paths and config discovery

`src/runtime_paths.py` is authoritative for directory-producing config values.
Linux defaults follow the XDG Base Directory Specification. macOS, Windows, and
Linux installs that already have `~/.plexichat` keep the legacy layout; the
one-time deprecation warning is emitted only on Linux, and only when
`~/.plexichat` already exists.

| Purpose | Linux (XDG) default | Legacy layout |
|---|---|---|
| Config | `$XDG_CONFIG_HOME/plexichat` (`~/.config/plexichat`) | `~/.plexichat/config` |
| Data | `$XDG_DATA_HOME/plexichat` (`~/.local/share/plexichat`) | `~/.plexichat/data` |
| State / logs | `$XDG_STATE_HOME/plexichat/logs` (`~/.local/state/plexichat/logs`) | `~/.plexichat/logs` |
| Cache / temp | `$XDG_CACHE_HOME/plexichat` (`~/.cache/plexichat`) | `~/.plexichat/temp` |

Config precedence, highest first: `--config` / `PLEXICHAT_CONFIG` → user config
→ `/etc/plexichat/config.yaml` (Linux, read-only) → `<checkout>/config/config.yaml`
(development fallback) → built-in defaults from `src/config_defaults.py`.
`PLEXICHAT_CONFIG_DIR` and `PLEXICHAT_DATA_DIR` override the user config and
data bases. Relative directory values are anchored to the relevant base, never
to the process working directory, and any value resolving inside the source
checkout is rejected with an error naming the key.

To migrate an existing install, move `config/config.yaml` and the `data`,
`logs`, `media`, `temp`, and `certs` directories into the XDG locations above,
then remove `~/.plexichat`. See [Configuration](../configuration.md) and
[Default configuration](../default-config.md).

## Configuration keys

`config.yaml` uses the keys declared in `src/config_defaults.py`. Common
mistakes:

| Wrong | Correct | Default |
|---|---|---|
| `api.host`, `api.port`, `api.workers` | `server.host`, `server.port`, `server.reload` | `127.0.0.1`, `8000`, `false` |
| `api.prefix` | `api.api_prefix` | `/api/v1` |
| Nested `cors.*` object | Flat `api.cors_*` keys, e.g. `api.cors_origins`, `api.cors_allow_methods` | — |
| `api.ssl` | Top-level `tls` | — |
| assuming `mediasoup` | `voice.sfu_backend` | `aiortc` (`mediasoup` and `janus` are opt-in) |

Always confirm a key against `src/config_defaults.py` before editing the server
config.

## Environment variables

`_apply_env_overrides()` in `src/server/config_loader.py` maps these onto the
in-memory config; `src/cli/main.py` reads a few directly.

| Variable | Effect |
|---|---|
| `PLEXICHAT_CONFIG` | Config file path, alternative to `--config`. |
| `PLEXICHAT_CONFIG_DIR`, `PLEXICHAT_DATA_DIR` | User config and data base directories. |
| `HOST`, `PORT` | Bind address and port, overriding `server.host` / `server.port`. |
| `NO_STRICT_CONFIG` | When `true`, continue even if `validate_config()` fails. |
| `LOG_LEVEL` | Logging level (uppercased). |
| `DATABASE_URL` | `postgres://`/`postgresql://` or `sqlite:///` connection; overrides the `database` section. |
| `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DBNAME`, `POSTGRES_SSLMODE` | Postgres connection fields used when `DATABASE_URL` is unset. |
| `DB_POOL_MIN_CONNECTIONS`, `DB_POOL_MAX_CONNECTIONS`, `DB_POOL_CONNECT_TIMEOUT`, `DB_POOL_MAX_IDLE_TIME`, `DB_POOL_VALIDATION_INTERVAL`, `DB_POOL_ENABLE_VALIDATION`, `DB_POOL_VALIDATION_QUERY` | Connection-pool settings; the validation query is restricted to `SELECT 1`, `SELECT 1;`, or `SELECT version();`. |
| `MONITORING_ENABLED`, `MONITORING_LOG_INTERVAL`, `MONITORING_METRICS_ENABLED`, `MONITORING_ALERT_*` | Monitoring and alert thresholds. |
| `SCANNER_ENABLED`, `SCANNER_HOST`, `SCANNER_PORT` | Media scanner settings. |
| `VALKEY_ENABLED`, `VALKEY_PORT`, `VALKEY_DB`, `VALKEY_CONNECTION_POOL` | Valkey settings. |
| `SEARCH_BACKEND`, `SEARCH_ENABLED`, `SEARCH_RESULT_LIMIT`, `SEARCH_BATCH_SIZE`, `SEARCH_WRITE_TIME_INDEXING`, `SEARCH_MEILISEARCH_HOST`, `SEARCH_MEILISEARCH_API_KEY`, `SEARCH_ELASTICSEARCH_HOSTS` | Search settings; `sqlite` is normalised to `sqlite_fts5` and `es` to `elasticsearch`. |
| `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY` | Key encryption keys used by the crypto layer and referenced by `migrate-kek`. |
| `PLEXICHAT_SMTP_PASSWORD` | SMTP password for email. |
| `PLEXICHAT_SELF_TEST` | Set internally by local `self-test` runs to allow loopback test fixtures; never set by `--status`. |
| `PLEXICHAT_NO_SAVE_ADMIN_CREDENTIALS` | When `1`, `reset-admin-password` prints the password but skips the on-disk credential file. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, including a passed `pre-flight` or `self-test`. |
| `1` | General failure: invalid config, occupied port, failed migration, failed self-test, or invalid `migrate-kek` arguments. |
| `2` | Invalid `self-test` flag combination: `--base-url` without `--status`, or `--purge-residue` with `--status`. |

## More examples

```bash
# Validate config and modules without serving
python main.py --config config/production.yaml pre-flight

# Read-only status of a live deployment
python main.py self-test --status --base-url https://example.com

# Fail a pipeline on any self-test failure
python main.py self-test || exit 1

# Safely rotate the webhook secret
cp config/production.yaml config/production.yaml.bak
python main.py --config config/production.yaml rotate-secrets

# Preview a KEK migration, then apply it
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY --kek-new-env PLEXICHAT_MESSAGE_KEY --kek-dry-run
```

For subcommand-specific flags, run `python main.py <subcommand> --help`.

## Related documentation

* [Getting started](../getting-started.md)
* [Configuration](../configuration.md)
* [Default configuration](../default-config.md)
* [API overview](../api/index.md)
* [Deployment overview](../deployment/overview.md)
* [Client troubleshooting](../troubleshooting/client-troubleshooting.md)
