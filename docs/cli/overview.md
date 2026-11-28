---
sidebar_position: 1
title: CLI Reference
description: Command-line interface reference for the Plexichat server
---

# Plexichat CLI reference

`python main.py` is the only server entry point. The root `main.py` is a thin
wrapper that adds `src/` to `sys.path` and delegates to `src.cli.main.main()`;
argument parsing and every subcommand live in `src/cli/main.py`.

## Synopsis

```bash
python main.py [global-options] [subcommand] [subcommand-options]
```

* `python main.py --help` lists the subcommands. `python main.py <subcommand> --help` shows help for a single subcommand.
* Global options go **before** the subcommand. When no subcommand is present, `start` is injected, so `python main.py --config ci.yaml` is equivalent to `python main.py --config ci.yaml start` (`_inject_default_subcommand` in `src/cli/main.py`).
* A misspelled subcommand produces a `Did you mean ...?` suggestion (`_SuggestionParser` in `src/cli/main.py`).

### Global options

| Option | Description |
|---|---|
| `--config PATH` | Path to a YAML config file. Takes precedence over `PLEXICHAT_CONFIG` and over auto-detection (`src/cli/main.py`, `src/server/config_loader.py`). |
| `--host HOST` | Bind address override. Falls back to `HOST`, then `server.host` (default `127.0.0.1`). |
| `--port PORT` | Bind port override (integer). Falls back to `PORT`, then `server.port` (default `8000`). |

## Subcommands at a glance

| Subcommand | Purpose | Binds a port? |
|---|---|---|
| `start` | Start the API server (the default) | Yes |
| `pre-flight` | Run the full startup sequence, then exit | No |
| `self-test` | Boot a local server, run the API self-test suite, then exit | Yes (except `--status --base-url`) |
| `create-config` | Write a factory-default `config.yaml` | No |
| `version` | Print the version string | No |
| `rotate-secrets` | Rotate the webhook signature secret in the config file | No |
| `reset-admin-password` | Recreate the admin user with a fresh password | No |
| `migrate-db` | Apply pending database migrations | No |
| `migrate-kek` | Validate, migrate, or roll back keyrings | No |

## `start`

Start the API server. This is what a bare `python main.py` runs.

```bash
python main.py
python main.py start
python main.py --host 0.0.0.0 --port 8080 start
python main.py --config config/production.yaml start
```

`_run_startup()` in `src/cli/main.py` performs these steps in order:

1. Create the platform runtime directories (`config`, `data`, `media`, `logs`, `temp`) via `runtime_dirs()` in `src/runtime_paths.py`. A resolved path inside the source checkout is refused.
2. Load configuration from `--config` / `PLEXICHAT_CONFIG`, or auto-detect the user config, then `/etc/plexichat/config.yaml`, then `<checkout>/config/config.yaml` (`setup_config()` in `src/server/config_loader.py`).
3. Set up logging and check security keys (`_check_security_keys`, `_ensure_media_signing_key`).
4. Validate config types with `server.validate_config()`; a failure exits `1` unless `NO_STRICT_CONFIG=true`.
5. Initialize utilities, licensing, and keyrings (`setup_utilities()`), then all core modules (`initialize_modules()`).
6. Build the FastAPI app (`create_application()`), which mounts REST routes under `/api/v1` and the WebSocket gateway at `/gateway` (`src/api/websocket/gateway.py`).

`start` then calls `server.run(host, port)`. If the server requests a restart, the CLI re-execs itself with `os.execv`.

## `pre-flight`

Run the same startup sequence as `start` but do not bind a port. Use it as a CI gate or before a restart.

```bash
python main.py pre-flight
python main.py --config config/staging.yaml pre-flight
python main.py --config config/ci.yaml pre-flight || exit 1
```

On success the command logs `Pre-flight checks passed` and `No port was bound`, then exits `0`. Any startup failure exits `1` (`_cmd_pre_flight` in `src/cli/main.py`).

## `self-test`

Boot a local server on `127.0.0.1`, run the automated API self-test suite against it, then shut down. Exit `0` on success, `1` on failure.

```bash
python main.py self-test
python main.py self-test --unlicensed
python main.py self-test --status
python main.py self-test --status --base-url https://example.com
python main.py self-test --purge-residue
```

| Flag | Behavior (`src/cli/main.py`, `src/cli/selftest.py`, `src/cli/status_probe.py`) |
|---|---|
| `--unlicensed` | Opt-in mode that excludes license-gated endpoints (for example `/api/v1/admin/plexijoin/*`) from the run. It is never inferred from local license state. Without the flag those routes remain in the suite: on a free install a `403` is recorded as an expected denial, while a licensed install must still answer `2xx`. |
| `--status` | Read-only liveness mode. Four unauthenticated probes run with no test allowances: `GET /health`, `GET /api/v1/status` (requires `X-RateLimit-Limit` and `X-RateLimit-Remaining`), `GET /openapi.json` (requires a non-empty `paths` object), and `GET /api/v1/version`. Nothing is created or mutated. |
| `--base-url URL` | Status-mode target, for example `https://example.com`. Valid **only** with `--status`; no local server is started and the checks run remotely. It exits `2` without `--status`. |
| `--purge-residue` | Run only the account-purge residue check and exit: purge a throwaway account through the admin endpoint, then read the database back to prove its server, channel, conversation, and uploaded file were removed. Opt-in and never part of the default suite because it deletes an account. Cannot be combined with `--status` (exit `2`). See [Account-purge residue check](../admin/purge-residue-check.md). |

## `create-config`

Write a default `config.yaml` containing all factory defaults, then exit.

```bash
python main.py create-config
```

The only write target is the user config directory returned by `writable_config_dirs()` in `src/runtime_paths.py`: `$XDG_CONFIG_HOME/plexichat` on a fresh Linux install, or legacy `~/.plexichat/config` for an existing install. The system directory `/etc/plexichat` and the source checkout are never write targets. If `config.yaml` already exists there, the command is a no-op and prints the existing path (`_cmd_create_config` in `src/cli/main.py`).

## `version`

Print the server version string and exit. The value comes from `VERSION` in `src/server/lifecycle.py`.

```bash
python main.py version
# Plexichat Server 1.0.0a239
```

## `rotate-secrets`

Regenerate `applications.webhook_signature_secret` with `secrets.token_hex(32)` and rewrite the config file in place.

```bash
python main.py rotate-secrets
python main.py --config config/production.yaml rotate-secrets
```

The config path comes from `--config`, `PLEXICHAT_CONFIG`, or auto-detection, in that order. Back the file up before rotating it in production (`_cmd_rotate_secrets` in `src/cli/main.py`).

## `reset-admin-password`

Recreate the bootstrap admin user when its password has been lost.

```bash
python main.py reset-admin-password
```

The command runs startup without a port check, calls `ensure_admin_user(db, force=True)`, deletes the existing admin row if present, creates a new one, prints the fresh password once, and writes it to `~/.plexichat/admin_credentials.txt` with mode `0600` (`src/core/admin/auth/helpers.py`). OTP setup is required on the first login with the new password.

## `migrate-db`

Apply all pending database migrations, print a summary, and exit.

```bash
python main.py migrate-db
python main.py migrate-db --dry-run
```

`--dry-run` simulates the migrations without writing changes (default `false`). Exit `0` on success, `1` on failure. See [Migrations](../migrations.md).

## `migrate-kek`

Validate, migrate, or roll back Key Encryption Keys (KEKs) for the configured keyrings.

```bash
# Validate integrity without changing anything
python main.py migrate-kek --kek-validate --kek-all

# Migrate one keyring from one KEK env var to another
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY \
  --kek-new-env PLEXICHAT_MESSAGE_KEY

# Migrate every keyring to one new KEK
python main.py migrate-kek --kek-all --kek-new-env PLEXICHAT_SYSTEM_KEY

# Roll back a keyring from its backup
python main.py migrate-kek --kek-rollback --kek-keyring message_keyring.json

# Dry run before a real migration
python main.py migrate-kek --kek-keyring message_keyring.json \
  --kek-old-env PLEXICHAT_SYSTEM_KEY \
  --kek-new-env PLEXICHAT_MESSAGE_KEY \
  --kek-dry-run
```

| Option | Description |
|---|---|
| `--kek-keyring FILE` | Keyring file to act on, for example `message_keyring.json`. |
| `--kek-old-env VAR` | Environment variable holding the old KEK. |
| `--kek-new-env VAR` | Environment variable holding the new KEK. Required by `--kek-all`. |
| `--kek-all` | Process all keyrings. |
| `--kek-validate` | Check keyring integrity without making changes. |
| `--kek-rollback` | Restore a keyring from its backup file. |
| `--kek-force` | Continue even if validation fails. |
| `--kek-dry-run` | Simulate without writing changes. |

See [Keyrings](../keyrings.md).

## Runtime paths and config discovery

Linux defaults follow the XDG Base Directory Specification; macOS and Windows keep the historic home-based layout (`src/runtime_paths.py`):

| Purpose | Linux default | Legacy layout |
|---|---|---|
| Config | `$XDG_CONFIG_HOME/plexichat` (`~/.config/plexichat`) | `~/.plexichat/config` |
| Data | `$XDG_DATA_HOME/plexichat` (`~/.local/share/plexichat`) | `~/.plexichat/data` |
| State / logs | `$XDG_STATE_HOME/plexichat/logs` (`~/.local/state/plexichat/logs`) | `~/.plexichat/logs` |
| Cache / temp | `$XDG_CACHE_HOME/plexichat` (`~/.cache/plexichat`) | `~/.plexichat/temp` |

If `~/.plexichat` already exists, that install keeps its layout and emits a one-time deprecation warning pointing at XDG.

Config precedence, highest first: `--config` / `PLEXICHAT_CONFIG` → user config → `/etc/plexichat/config.yaml` (Linux, read-only) → `<checkout>/config/config.yaml` (development fallback) → built-in defaults from `src/config_defaults.py`. `PLEXICHAT_CONFIG_DIR` and `PLEXICHAT_DATA_DIR` override the user config and data bases. Relative directory-producing values are anchored to those bases, never to the process working directory, and any value resolving inside the source checkout is rejected with an error naming the key. PlexiSum's development opt-in resolves under `<data-root>/dev`.

To migrate an existing install, move `config/config.yaml` and the `data`, `logs`, `media`, `temp`, and `certs` directories into the XDG locations above, then remove `~/.plexichat`. See [Configuration](../configuration.md) and [Default configuration](../default-config.md).

## Configuration keys

`config.yaml` uses the keys declared in `src/config_defaults.py`. Common mistakes:

| Wrong | Correct | Notes |
|---|---|---|
| `api.host`, `api.port`, `api.workers` | `server.host`, `server.port`, `server.reload` | Binding lives under `server`. |
| `api.prefix` | `api.api_prefix` | Default `/api/v1`. |
| Nested `cors.*` object | Flat `api.cors_*` keys | For example `api.cors_origins`, `api.cors_allow_methods`. |
| `api.ssl` | top-level `tls` | TLS is its own section. |
| assuming `mediasoup` | `voice.sfu_backend` | Default backend is `aiortc`; `mediasoup` and `janus` are opt-in. |

Always confirm a key against `src/config_defaults.py` before editing the server config.

## Environment variables

`_apply_env_overrides()` in `src/server/config_loader.py` maps these variables onto the in-memory config. The CLI also reads a few directly (`src/cli/main.py`).

| Variable | Effect |
|---|---|
| `PLEXICHAT_CONFIG` | Config file path (alternative to `--config`). |
| `PLEXICHAT_CONFIG_DIR` / `PLEXICHAT_DATA_DIR` | User config / data base directories. |
| `HOST` / `PORT` | Bind address and port (override `server.host` / `server.port`). |
| `NO_STRICT_CONFIG` | When `true`, do not exit on config validation failure. |
| `LOG_LEVEL` | Logging level. |
| `DATABASE_URL`, `POSTGRES_*` | Database connection settings. |
| `DB_POOL_*` | Connection pool settings. |
| `MONITORING_*` | Monitoring and alert thresholds. |
| `VALKEY_*`, `SEARCH_*`, `SCANNER_*` | Corresponding service settings. |
| `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY` | KEKs used by `migrate-kek` and the crypto layer. |
| `PLEXICHAT_SMTP_PASSWORD` | SMTP password for email. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, including a passed `pre-flight` or `self-test`. |
| `1` | General failure: invalid config, failed migration, failed self-test, or a port already in use. |
| `2` | Invalid flag combination for `self-test` (`--base-url` without `--status`, or `--purge-residue` with `--status`). |

## More examples

```bash
# Validate config and all modules without serving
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
* [API overview](../api/index.md)
* [Deployment overview](../deployment/overview.md)
* [Client troubleshooting](../troubleshooting/client-troubleshooting.md)
