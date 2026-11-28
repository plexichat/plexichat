# Migrate from SQLite to PostgreSQL

Plexichat can run on SQLite for a small deployment and move to PostgreSQL later. The `migrate_to_postgres` command copies application data from SQLite into an empty PostgreSQL database, creates the target schema with the same migration system the server uses, and verifies counts and content before it reports success.

This is a one-way copy: the source SQLite file is read, never modified, and the target database is rebuilt from it. Keep the SQLite backup until the new deployment has been running cleanly. The implementation lives in `src/core/migrations/cli.py` and `src/core/migrations/cloner.py`.

## When to move to PostgreSQL

Use PostgreSQL when you need multiple server processes, concurrent writers, replication, or high availability. SQLite is single-writer and is fine for development and small, mostly read deployments. See [Database configuration](configuration/config-database.md) and [Performance tuning](../performance.md).

The bundled Docker Compose stack pins `postgres:18-alpine` (`docker/docker-compose.yml`). Use PostgreSQL 18 on a self-managed server so behavior matches the containerized deployment.

## Prerequisites

- Stop the server, workers, and any clients that write to the SQLite database before you start. The migrator pages through the source in a deterministic order; concurrent writes can produce an inconsistent copy.
- Back up the SQLite file. For this command the source path is `data/plexichat.db` relative to the current working directory (see the note about `--sqlite-path` below). The server's default config resolves to `$XDG_DATA_HOME/plexichat/plexichat.db` on Linux, with legacy installs keeping `~/.plexichat/data/plexichat.db` (`src/runtime_paths.py`).
- Run from the repository root so `config/config.yaml` and `data/plexichat.db` resolve as expected.
- Have the PostgreSQL driver available. `pg8000==1.31.5` is a pinned project dependency in `requirements/base.txt`. Install the project requirements in the environment you use for the migration, or install just the driver with `pip install pg8000`.
- Make sure the target database is empty. The migrator deletes all rows in each target table before copying it.
- Use a PostgreSQL user that owns the target tables or has `CREATE` and `TRIGGER` privileges. The migration system creates tables and indexes; the search indexer creates triggers and GIN indexes; the cloner calls `pg_get_serial_sequence`/`setval` to reset `SERIAL` sequences. The cloner also attempts `SET session_replication_role = 'replica'` to skip foreign-key checks during bulk insert. That requires superuser; if it is denied, the cloner logs a warning and continues with foreign-key checks active.

## Configure the PostgreSQL target

`migrate_to_postgres` re-resolves the database section from the environment each time it connects. Set **one** of the following before you run it.

Option A — individual variables:

```bash
export POSTGRES_HOST=localhost
export POSTGRES_PORT=5432
export POSTGRES_USER=plexichat
export POSTGRES_PASSWORD='your-password'
export POSTGRES_DBNAME=plexichat
export POSTGRES_SSLMODE=prefer
```

Option B — a connection URL:

```bash
export DATABASE_URL='postgresql://plexichat:your-password@localhost:5432/plexichat'
```

If both are set, `DATABASE_URL` wins when it starts with `postgres://` or `postgresql://`. Without either, the target resolves to the default SQLite database — the same as the source — and the cloner refuses to run.

This command reads connection details from the environment, not from `config/config.yaml`. A config file may still be present; the migration CLI force-reloads the environment-derived database section so the source and target connections cannot accidentally be the same database.

## Run the migration

Dry-run first. The dry run creates the schema inside a transaction, rolls it back, and skips the data copy:

```bash
python -m src.core.migrations.cli migrate_to_postgres --dry-run
```

Then run the real migration:

```bash
python -m src.core.migrations.cli migrate_to_postgres
```

A successful dry run ends with:

```text
DRY RUN: Schema initialized in transaction (will be rolled back).
Skipping data clone in dry run mode.
```

`--sqlite-path` defaults to `data/plexichat.db`. The flag sets the `SQLITE_PATH` environment variable, but the migrator rebuilds the database section from the environment with the SQLite source path fixed at `data/plexichat.db`. To migrate a non-default source, put it at that path (or run from a directory where that path is the source) rather than relying on the flag.

`python main.py migrate-db` is a different command: it applies pending migrations to the database selected in the loaded configuration and exits. It does not clone data. Use it to bring the source or target schema up to date; see [Migration management](../migrations.md).

## What the command does

1. Sets the source to SQLite and validates it. `validate_source_status()` fails if the source has pending or failed migrations, so fix those first.
2. Restores the PostgreSQL environment and creates a fresh target connection. `DataCloner` refuses to continue if source and target resolve to the same database: SQLite paths are compared with `realpath`, PostgreSQL targets by host, port, and database name.
3. Initializes the target schema by running all application migrations against PostgreSQL.
4. Discovers source tables. Migration bookkeeping tables (`migrations_history`, `migration_logs`, `migration_uptime`, `migration_lock`, `emergency_override_tokens`) are excluded so the target keeps its own history.
5. For each table: delete the target rows inside one transaction, copy rows in batches of 1000 ordered by `id` (or the first column), verify the target count equals the source count, then commit. A failure rolls that table back.
6. Reset each `SERIAL` sequence with `setval(pg_get_serial_sequence(?, 'id'), COALESCE(MAX(id), 1))` so new IDs do not collide.
7. Initialize PostgreSQL search. `PostgresIndexer.initialize()` adds `tsvector` columns, GIN indexes, and insert/update triggers for `search_messages`, `search_users`, and `search_servers`. An error here is logged but does not abort the clone.
8. Verify every cloned table by comparing full row counts and a SHA-256 content signature over the first 50,000 rows in key order. Counts alone can miss lossy SQLite-to-PostgreSQL value conversions.

## Verify and switch over

The command prints a summary when verification passes:

```text
Verifying data integrity...
Migration SUCCESSFUL!
Total tables cloned: 32
Total rows cloned:   15420
```

If counts or content differ, it reports `Migration completed with WARNINGS - row count mismatches found!` with the number of mismatched tables. Do not switch over until you have compared those tables.

To point the server at PostgreSQL permanently, set the database type and connection block in `config/config.yaml`, or use the environment interpolation already present in `src/config_defaults.py`:

```yaml
database:
  type: postgres
  postgres:
    host: ${POSTGRES_HOST:-localhost}
    port: 5432
    user: ${POSTGRES_USER:-postgres}
    password: ${POSTGRES_PASSWORD:-}
    dbname: ${POSTGRES_DBNAME:-plexichat}
    sslmode: ${POSTGRES_SSLMODE:-prefer}
```

Restart the server according to your deployment. For the bundled stack:

```bash
docker compose up -d
```

Then check health (the API router is mounted at `api.api_prefix`, default `/api/v1`):

```bash
curl -f http://localhost:8000/api/v1/ready
curl -f http://localhost:8000/api/v1/health
```

Keep the SQLite backup until the PostgreSQL deployment has been exercised. There is no built-in reverse clone: to go back, restore the configuration to SQLite and restore the backup file.

## Troubleshooting

**`DataCloner refused: target_db resolves to the same database as source_db`** — no PostgreSQL environment was supplied, so the target defaulted to SQLite. Set `POSTGRES_HOST` or `DATABASE_URL` as shown above.

**`Source database is not in a stable state`** — the source has pending or failed migrations. Run `python main.py migrate-db` (or `python -m src.core.migrations.cli apply_migrations`) against the source first.

**Permission or trigger errors** — the target user needs to own the tables or have `CREATE`/`TRIGGER` privileges and be able to reset sequences. A `Could not set session_replication_role` warning is non-fatal; foreign-key checks simply stay active.

**Search initialization error in the log** — the data clone still completes. Check that `search_messages`, `search_users`, and `search_servers` exist with their GIN indexes and triggers before cutover.

**Row-count mismatch warnings** — compare source and target tables. The verifier also hashes row content, so a `content_match: false` entry means values changed in transit (for example, SQLite dynamic typing landing as text).

**`ModuleNotFoundError` for `pg8000`** — run the migration in an environment with the project's requirements installed.

## Related documentation

- [Database configuration](configuration/config-database.md) — connection settings and SQLite/PostgreSQL choices.
- [Migration reference](../migration-reference.md) — the committed migration set.
- [Migration management](../migrations.md) — CLI commands, status, and rollback rules.
- [Performance tuning](../performance.md) — capacity and connection-pool guidance.
- [Deployment overview](index.md) — supported deployment topologies.
