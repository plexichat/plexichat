# Plexichat server

[![dev pipeline status](https://gitlab.plexichat.com/plexichat/plexichat/badges/dev/pipeline.svg)](https://gitlab.plexichat.com/plexichat/plexichat/-/pipelines)
[![master pipeline status](https://gitlab.plexichat.com/plexichat/plexichat/badges/master/pipeline.svg)](https://gitlab.plexichat.com/plexichat/plexichat/-/pipelines)
[![tag](https://img.shields.io/gitlab/v/tag/plexichat%2Fplexichat?gitlab_url=https://gitlab.plexichat.com)](https://gitlab.plexichat.com/plexichat/plexichat/-/tags)
[![license](https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue)](https://gitlab.plexichat.com/plexichat/plexichat/-/blob/master/LICENSE)

Plexichat is a real-time messaging platform with a REST API and WebSocket gateway.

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
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/base.txt
python main.py
```

Requirements:

* Python `3.14.8` (see `docker/Dockerfile:1`)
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
warning). On macOS and Windows the historic home-based layout is unchanged.

## Documentation

Configuration, authentication, API routes, and gateway details live in the
[docs](docs/index.md). Supported providers are `google`, `github`, `microsoft`, and `gitlab`.

## Licensing

Plexichat requires a license for commercial use. Without one, premium features are disabled.
Contact `sales@plexichat.com` or visit `https://plexichat.com`.

## Project structure

```
plexichat/
+-- main.py                 # Entry point
+-- requirements/base.in    # Direct deps (source of truth)
+-- requirements/base.txt   # Pinned hashes (generated)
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
docker exec plexichat-backup-1 /scripts/backup.sh restore-db latest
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

Client chat-runtime tests (run from the `plexichat-client` repo root, not this repo):

```bash
node --test tests/unit/channel-ratchet.test.mjs tests/unit/websocket-dedup.dom.test.mjs
```

For details, see `src/tests/README.md` and `docs/README.md`.

## Version

Current version: `1.0.0a250` (Alpha), defined in `src/server/lifecycle.py:16`.
See [versioning](docs/deployment/versioning.md#release-flow) for the release flow.
