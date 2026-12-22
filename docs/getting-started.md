# Get started with Plexichat

Plexichat is a real-time messaging platform with a REST API and a WebSocket gateway. This guide takes you from a fresh checkout to a running server you can verify and connect a client to. For a container-first walkthrough, see [Docker quick start](deployment/docker/quick-start.md).

## 1. Prerequisites

* **Python 3.14** for a source install (the Docker image pins `3.14.8`; see `docker/Dockerfile`).
* **Docker 20.10+** and **Docker Compose 2.0+**, with roughly 4 GB RAM and 10 GB free disk, for the container path.
* **Node 22** only if you build the web client yourself (see [Static client](features/static-client.md)); the client repo's `Dockerfile` and CI use the Node 22 line.

A local source install starts with SQLite and Valkey disabled. The Compose stack uses PostgreSQL 18, Valkey 9.1.1 and RustFS (S3-compatible object storage). See [Requirements](deployment/requirements.md).

## 2. Install

### Option A — Quick deploy (no checkout required)

The standalone scripts provision secrets, configuration and the Compose stack:

```bash
# Linux / macOS
curl -sSL https://plexichat.com/deploy.sh | bash
```

```powershell
# Windows (PowerShell)
irm https://plexichat.com/deploy.ps1 | iex
```

The scripts are interactive by default; pass `--non-interactive` to accept defaults.

### Option B — Docker Compose from a checkout

Create a secure environment file, then start the stack:

```bash
umask 077
cp .env.example .env
chmod 600 .env
# Edit .env: set strong values for POSTGRES_PASSWORD, VALKEY_PASSWORD,
# S3_ACCESS_KEY, S3_SECRET_KEY and BACKUP_RESTIC_PASSWORD, replace the
# PLEXICHAT_SYSTEM_KEY / PLEXICHAT_MESSAGE_KEY / PLEXICHAT_MEDIA_KEY
# placeholders with generated keys, and pin BACKEND_VERSION /
# CLIENT_VERSION to release tags.
export BACKEND_VERSION=1.0.0a252 CLIENT_VERSION=1.0.0a154
# The compose file lives in docker/: select it explicitly while keeping the
# project directory at the checkout root, so .env and the ./config and
# ./docker/runtime mounts resolve from here.
docker compose --project-directory . -f docker/docker-compose.yml up -d
# Wait for "Application startup complete" in the log stream:
docker compose --project-directory . -f docker/docker-compose.yml logs -f backend
```

`BACKEND_VERSION` and `CLIENT_VERSION` must be pinned release tags following semantic versioning, e.g. `1.0.0a252` for the backend and `1.0.0a154` for the client: floating tags such as `latest` or `dev` are refused unless you explicitly opt in with `ALLOW_UNPINNED_IMAGES=1` for audited, non-production use. Never commit `.env` to version control. See [Docker quick start](deployment/docker/quick-start.md) and [Docker overview](deployment/docker/index.md).

### Option C — Run from source (development)

```bash
git clone https://gitlab.plexichat.com/plexichat/plexichat.git
cd plexichat
python3 --version                 # must report 3.14.x
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/base.txt
# Required on first run: startup refuses an insecure key source. Generate one
# key and reuse the same value on every start (a new key cannot decrypt the
# existing keyring).
export PLEXICHAT_SYSTEM_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
python main.py                     # start the server
```

`main.py` is the only entry point; it delegates to the `src.cli.main` module. Dependencies are hash-pinned in `requirements/base.txt`; install `requirements/dev.txt` when you need the test/development toolchain.

## 3. Configure

### Default paths

On every start the server creates the config, data, `data/media`, logs and temp directories resolved by `src/runtime_paths.py`: on a fresh Linux install `$XDG_CONFIG_HOME/plexichat`, `$XDG_DATA_HOME/plexichat` (with `media/`), `$XDG_STATE_HOME/plexichat/logs` and `$XDG_CACHE_HOME/plexichat`; an existing `~/.plexichat` install keeps its legacy layout. With the defaults, the SQLite database is `$XDG_DATA_HOME/plexichat/plexichat.db` (legacy `~/.plexichat/data/plexichat.db`) and the generated admin password is written to `~/.plexichat/admin_credentials.txt` (mode `0600`).

### Config file resolution

`src/server/config_loader.py` resolves the configuration file in this order:

1. `--config PATH` (global CLI option) or `PLEXICHAT_CONFIG` is used directly.
2. Otherwise the first existing file of the user config (`$PLEXICHAT_CONFIG_DIR/config.yaml` when set; otherwise `$XDG_CONFIG_HOME/plexichat/config.yaml`, or `~/.plexichat/config/config.yaml` for a legacy install), then `/etc/plexichat/config.yaml` on Linux, then `<repo>/config/config.yaml`.
3. If none exists, the user config path is the default; startup does not create that file for you.

The YAML file is deep-merged over the built-in defaults, then environment-variable overrides are applied. To generate a default config:

```bash
python main.py create-config
```

It writes to the user config directory only (never `/etc` or the checkout) and is a no-op if a file already exists there. See [Configuration overview](configuration.md) and [Default configuration](default-config.md).

### Defaults you will use first

| Setting | Default | Meaning |
| --- | --- | --- |
| `server.host` / `server.port` | `127.0.0.1` / `8000` | Bind address and HTTP port |
| `api.api_prefix` | `/api/v1` | Prefix for every REST route |
| `database.type` | `sqlite` | Use `postgres` in production |
| `valkey.enabled` | `false` | Enable for multi-worker deployments |
| `docs.path` | `/docs/api` | Narrative documentation portal |
| `api.docs_url` / `redoc_url` / `openapi_url` | `/docs` / `/redoc` / `/openapi.json` | Interactive and machine-readable API docs |
| `tls.enabled` | `false` | TLS certificate paths default to `$XDG_CONFIG_HOME/plexichat/certs/` (`~/.plexichat/config/certs/` for a legacy install) |
| `admin_ui.path` | `/admin` | Admin UI mount path |

These values come from `src/config_defaults.py`.

### Environment variables

Environment variables are applied after the config file. Boolean values accept `true`, `1` or `yes` (case-insensitive).

| Variable | Effect |
| --- | --- |
| `PLEXICHAT_CONFIG` | Config file path (alternative to `--config`) |
| `HOST`, `PORT` | Override `server.host` / `server.port` |
| `NO_STRICT_CONFIG` | Set to `true` to continue startup despite a config validation failure |
| `DATABASE_URL` | `postgres://` / `postgresql://` or `sqlite:///…`, replaces the database section |
| `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DBNAME`, `POSTGRES_SSLMODE` | PostgreSQL connection settings |
| `DB_POOL_*` | Connection-pool size, timeouts and validation query |
| `VALKEY_HOST`, `VALKEY_PORT`, `VALKEY_PASSWORD`, `VALKEY_ENABLED` | Valkey cache and session store |
| `SEARCH_BACKEND`, `SEARCH_*` | Search backend (`sqlite_fts5` by default) |
| `LOG_LEVEL` | Log verbosity |
| `MONITORING_*` | Monitoring and alert thresholds |
| `PLEXICHAT_SYSTEM_KEY`, `PLEXICHAT_MESSAGE_KEY`, `PLEXICHAT_MEDIA_KEY` | Encryption keys; startup requires a secure source (TPM/HSM or environment-provided key) by default |
| `PLEXICHAT_NO_SAVE_ADMIN_CREDENTIALS` | Set to `1` to print the admin password to the console only |

For the Compose stack, `.env` also carries `BACKEND_VERSION`, `CLIENT_VERSION`, `S3_*`, `BACKUP_RESTIC_PASSWORD` and SMTP settings. See [configuration options](configuration.md).

## 4. First run

Validate the setup without binding a port, then start the server:

```bash
python main.py pre-flight
python main.py                     # equivalent to: python main.py start

# Bind all interfaces or a different port:
python main.py --host 0.0.0.0 --port 8080 start
```

`pre-flight` includes the secure encryption-key check: without a TPM/HSM or `PLEXICHAT_SYSTEM_KEY` it exits with a security error, so set the key first on a fresh host. Global options (`--config`, `--host`, `--port`) must come before the subcommand. On first boot the `admin` user is created with a randomly generated password: it is printed to the console and written to `~/.plexichat/admin_credentials.txt` (mode `0600`). If you later regenerate it with `python main.py reset-admin-password`, OTP setup is required on first login with the new password.

With the defaults, these URLs are available once the server is up:

| Surface | URL |
| --- | --- |
| REST API | `http://127.0.0.1:8000/api/v1` |
| WebSocket gateway | `ws://127.0.0.1:8000/gateway` |
| Readiness probe | `http://127.0.0.1:8000/api/v1/ready` |
| Health probe | `http://127.0.0.1:8000/api/v1/health` |
| Swagger UI / ReDoc / OpenAPI | `http://127.0.0.1:8000/docs`, `/redoc`, `/openapi.json` |
| Narrative docs | `http://127.0.0.1:8000/docs/api` |
| Admin UI | `http://127.0.0.1:8000/admin` |

## 5. Verify the installation

```bash
python main.py version             # print the server version
python main.py pre-flight          # full config and module validation, no port bound
python main.py self-test           # API self-test suite; exit 0 on success
python main.py self-test --status  # 4 read-only liveness checks; exit 0 when all pass

curl -fsS http://127.0.0.1:8000/api/v1/ready
curl -fsS http://127.0.0.1:8000/api/v1/health
curl -fsS http://127.0.0.1:8000/openapi.json | head -c 200
```

`python main.py self-test --status --base-url https://your-host` runs the same read-only checks against a remote deployment without starting a local server. Before applying database changes, validate them with `python main.py migrate-db --dry-run`, then run `python main.py migrate-db`. Open `http://127.0.0.1:8000/docs` for interactive endpoint exploration.

## 6. CLI commands

The command form is `python main.py [global-options] <subcommand>`; with no subcommand, `start` is assumed.

| Subcommand | Purpose |
| --- | --- |
| `start` | Start the API server (default) |
| `pre-flight` | Run the full startup sequence, then exit without binding a port |
| `self-test` | Boot the server, run the API self-test suite, then exit |
| `create-config` | Write a default `config.yaml` and exit |
| `version` | Print the version string and exit |
| `rotate-secrets` | Regenerate `applications.webhook_signature_secret` |
| `reset-admin-password` | Create a fresh random admin password |
| `migrate-db` | Apply pending migrations (`--dry-run` simulates them) |
| `migrate-kek` | Validate, migrate or roll back Key Encryption Keys |

See the [CLI reference](cli/overview.md) for every flag, including `self-test --unlicensed`, `self-test --purge-residue`, `--base-url` and the KEK options.

## 7. Make your first requests

Log in with the bootstrap admin credentials and use the returned session token:

```bash
curl -fsS -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<from console or admin_credentials.txt>"}'

curl -fsS http://127.0.0.1:8000/api/v1/users/@me \
  -H "Authorization: Bearer YOUR_SESSION_TOKEN"
```

When 2FA is enabled, complete login by submitting the TOTP code to `/api/v1/auth/2fa`. Bot accounts authenticate with `Authorization: Bot YOUR_BOT_TOKEN` instead. Some deployments also require the `X-API-Access-Token` header; see [Authentication](api/authentication.md) and [API access tokens](deployment/configuration/config-api.md).

For real-time events, connect to the gateway, read `HELLO` (opcode `10`), reply with `IDENTIFY` (opcode `2`) and send heartbeats (opcode `1`):

```javascript
const ws = new WebSocket('ws://127.0.0.1:8000/gateway');
ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);
  if (msg.op === 10) {
    setInterval(() => ws.send(JSON.stringify({ op: 1, d: null })), msg.d.heartbeat_interval);
    ws.send(JSON.stringify({ op: 2, d: { token: 'YOUR_SESSION_TOKEN' } }));
  } else if (msg.op === 0) {
    console.log('Event:', msg.t, msg.d);
  }
};
```

See [WebSocket connection](websocket/connection.md) for payload formats, intents and reconnect behavior.

## 8. Next steps

* [Configuration overview](configuration.md) and [Default configuration](default-config.md)
* [API reference](api/index.md) and [Authentication](api/authentication.md)
* [WebSocket connection](websocket/connection.md) and [Rate limits](rate-limits.md)
* [Security](security.md) and [Deployment getting started](deployment/getting-started.md)
* [Docker quick start](deployment/docker/quick-start.md) and [Requirements](deployment/requirements.md)
* [Admin getting started](admin/getting-started.md) and [End-user getting started](end-user/getting-started.md)
* [CLI reference](cli/overview.md) and [Client troubleshooting](troubleshooting/client-troubleshooting.md)
