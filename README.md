# Plexichat server

[![dev pipeline status](https://gitlab.plexichat.com/plexichat/plexichat/badges/dev/pipeline.svg)](https://gitlab.plexichat.com/plexichat/plexichat/-/pipelines)
[![master pipeline status](https://gitlab.plexichat.com/plexichat/plexichat/badges/master/pipeline.svg)](https://gitlab.plexichat.com/plexichat/plexichat/-/pipelines)
[![tag](https://img.shields.io/gitlab/v/tag/plexichat%2Fplexichat?gitlab_url=https://gitlab.plexichat.com)](https://gitlab.plexichat.com/plexichat/plexichat/-/tags)
[![license](https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue)](https://gitlab.plexichat.com/plexichat/plexichat/-/blob/master/LICENSE)

Plexichat is a self-hosted real-time messaging platform. You run the server
yourself and connect to it with the Plexichat web client or your own client
through the REST API and WebSocket gateway.

The server provides:

* **Servers, channels, and direct messages** — text and voice channels,
  threads, replies, reactions, pins, message search, and per-channel read
  state.
* **Roles and permissions** — server roles, channel overrides, invites,
  bans, audit logs, and AutoMod rules.
* **Voice, video, and screen share** — WebRTC media through the SFU
  gateway, with listening and speaking indicators.
* **Accounts and security** — email registration, OAuth login, two-factor
  authentication, passkeys, trusted devices, per-session duration controls,
  and end-to-end encryption support.
* **Bots and integrations** — bot and application accounts, webhooks, and
  slash commands.
* **PlexiSuite** — collaborative artifacts and apps such as PlexiSum
  workbooks, PlexiStash storage, PlexiScribe documents, PlexiScript, and
  PlexiBoard.
* **Media** — file and avatar uploads, image previews, video metadata, and
  optional malware scanning.

The server is written in Python with FastAPI and an asynchronous
architecture. It stores data in SQLite for small installs or PostgreSQL for
production, and uses Valkey for cache, presence, and cross-worker events.
The web client lives in the separate `plexichat-client` repository.

## Deploy quickly

Use the standalone deploy scripts to provision secrets, config, and the Docker Compose stack. You do not need to clone the repository.

**Linux or macOS:**

```bash
curl -sSL https://plexichat.com/deploy.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://plexichat.com/deploy.ps1 | iex
```

The scripts are interactive by default. Use `--non-interactive` to accept defaults.

## Run from source (development only)

```bash
git clone https://gitlab.plexichat.com/plexichat/plexichat.git
cd plexichat
python3 --version   # must report 3.14.x
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/base.txt
# Required on first run: startup refuses an insecure key source. Generate one
# key and reuse the same value on every start (a new key cannot decrypt the
# existing keyring).
export PLEXICHAT_SYSTEM_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
python main.py
```

Requirements:

* Python `3.14` (the Docker image pins `3.14.8`; see `docker/Dockerfile:1`)
* PostgreSQL `18-alpine` and Valkey `9.1.1-alpine` when you use Docker Compose (see `docker/docker-compose.yml:76`, `docker/docker-compose.yml:111`)
* Node `22` for the client build (the client repo's `Dockerfile` and CI use the Node 22 line)

Useful commands:

| Command | Purpose |
|---|---|
| `python main.py` | Start the server on `http://127.0.0.1:8000` |
| `python main.py pre-flight` | Validate config without starting |
| `python main.py --help` | List CLI options |

On Linux, runtime data lives under `$XDG_DATA_HOME/plexichat` (fallback
`~/.local/share/plexichat`), config under `$XDG_CONFIG_HOME/plexichat`
(fallback `~/.config/plexichat`), and logs under
`$XDG_STATE_HOME/plexichat/logs` (fallback `~/.local/state/plexichat/logs`).
Existing installs with `~/.plexichat` keep that layout (with a one-time
warning). On macOS and Windows the home-based layout is unchanged (see
`src/runtime_paths.py`).

## Documentation

Configuration, authentication, API routes, and gateway details live in the
[docs](docs/index.md). For example:

* [Getting started](docs/getting-started.md) — install, configure, and run.
* [Configuration](docs/configuration.md) and [default config](docs/default-config.md).
* [Deployment](docs/deployment/index.md) and [Docker](docs/deployment/docker/index.md).
* [API reference](docs/api/index.md) and [WebSocket gateway](docs/websocket/index.md).
* [Security](docs/security.md) and [rate limits](docs/rate-limits.md).

Supported providers are `google`, `github`, `microsoft`, and `gitlab`.

## Project structure

```
plexichat/
+-- main.py                 # Entry point
+-- requirements/           # Dependency locks and their inputs
|   +-- base.in             # Direct runtime deps (source of truth)
|   +-- base.txt            # Pinned runtime hashes (generated with uv)
|   +-- dev.in              # Test and developer tooling
|   +-- dev.txt             # Pinned dev hashes (generated with uv)
|   +-- uv.lock             # uv lock for the requirements inputs
+-- config/                 # Default config templates
+-- docs/                   # Narrative docs (portal at /docs/api)
+-- src/
|   +-- api/routes/         # REST endpoints
|   +-- api/websocket/      # Gateway
|   +-- core/               # Domain logic
|   +-- utils/              # Helpers
+-- docker/                 # Compose assets
```

## Back up

Losing `~/.plexichat` key material makes encrypted data unrecoverable. The Compose `backup` service takes daily restic snapshots (see `docker/README.md`):

```bash
docker exec plexichat-backup-1 /scripts/backup.sh list
docker exec -e RESTORE_CONFIRM=yes plexichat-backup-1 /scripts/backup.sh restore-db latest
```

For production, set `PLEXICHAT_SYSTEM_KEY` instead of relying on `.machine_key`. See `docs/security.md`.

## Test

Test frameworks are test-only dependencies, so install the dev lock (it
includes the runtime tree):

```bash
pip install --require-hashes -r requirements/dev.txt
pytest src/tests
pytest src/tests -m "slow"          # Timing-sensitive suites
pytest src/tests -m "postgres"      # Requires Postgres
```

Client chat-runtime tests run from the `plexichat-client` repo root, not this repo:

```bash
node --test tests/unit/channel-ratchet.test.mjs tests/unit/websocket-dedup.dom.test.mjs
```

For details, see `src/tests/README.md` and `docs/README.md`.

## Licensing

Plexichat requires a license for commercial use. Without one, premium features are disabled.
Contact `sales@plexichat.com` or visit `https://plexichat.com`.

## Version

Current version: `1.0.0a253` (Alpha), defined in `src/server/lifecycle.py:16`.
See [versioning](docs/deployment/versioning.md#release-flow) for the release flow.
