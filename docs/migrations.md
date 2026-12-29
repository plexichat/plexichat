# Migration management

Plexichat's migration system applies ordered, checksummed schema changes and records every outcome in dedicated database tables. It combines a version-ordered runner, a cross-process lock, checksum/tamper guards, an optional irreversible-migration uptime gate, and single-use emergency override tokens.

Everything on this page is taken from the committed implementation in `src/core/migrations/`:

| Module | Responsibility |
|---|---|
| `src/core/migrations/manager.py` | Discovery, ordering, locking orchestration, results |
| `src/core/migrations/runner.py` | Module loading, transaction handling, SQL screening |
| `src/core/migrations/validator.py` | File discovery, checksums, dependency/order checks |
| `src/core/migrations/tracker.py` | History, logs, uptime sessions, override tokens |
| `src/core/migrations/locking.py` | SQLite lock table / PostgreSQL advisory lock |
| `src/core/migrations/schema.py` | Tracking-table DDL |
| `src/core/migrations/cli.py` | `python -m src.core.migrations.cli` subcommands |
| `src/cli/migrate_db.py` | `python main.py migrate-db` handler |
| `src/api/routes/admin/migrations.py` | Admin panel read/run/rollback/override endpoints |

For the authoritative list of schemas and modules that migration `000` calls, see the [Migration reference](migration-reference.md).

## At a glance

| Goal | Command or endpoint |
|---|---|
| Apply pending migrations | `python main.py migrate-db` |
| Validate without applying | `python main.py migrate-db --dry-run` |
| List status | `PYTHONPATH=src python -m src.core.migrations.cli list_migrations` |
| Validate checksums | `PYTHONPATH=src python -m src.core.migrations.cli validate_migrations` |
| Create a migration file | `PYTHONPATH=src python -m src.core.migrations.cli create_migration "add users table"` |
| Roll one back | `PYTHONPATH=src python -m src.core.migrations.cli rollback_migration 001` |
| Inspect and run from the admin panel | `GET/POST /api/v1/admin/migrations...` (see [Admin API](#admin-api)) |

## When migrations run

**At server startup.** `src/server/initializer.py` calls `run_migrations(db)` directly after connecting to the database; it does not consult a configuration flag. The `database.migrations.auto_migrate` key is defined in `src/config_defaults.py` (default `true`) but no code in the committed tree reads it. Do not rely on setting `auto_migrate: false` to prevent startup migrations.

**On demand.** `python main.py migrate-db` loads `config/config.yaml`, connects to the database, prints `Migration Status: <applied> applied, <pending> pending`, applies pending migrations, and exits `0` on success or `1` on failure (`src/cli/migrate_db.py`). `python main.py migrate-db --dry-run` prints the same status and a `DRY RUN` notice, executes each migration inside a transaction that is rolled back, and exits `0` without writing tracker rows.

**Through the module CLI or admin API.** See [CLI reference](#cli-reference) and [Admin API](#admin-api).

## How a migration is applied

The batch path is `MigrationManager.apply_all_pending()` (`src/core/migrations/manager.py`), reached from `run_migrations()`:

1. **Discover.** `validator.get_migration_files()` scans `src/core/migrations/migrations/` (resolved from `manager.py`'s own directory, not from configuration). It accepts `*.py` files except `__init__.py`, takes the leading numeric prefix of the filename as the version, and sorts numerically. The configured `database.migrations.migration_dir` value is not read by the manager.
2. **Compute pending.** A version is pending when it is not present in `SELECT version FROM migrations_history WHERE status = 'completed'` (`MigrationTracker.get_applied_migrations()`).
3. **Validate order.** `validator.validate_migration_order()` logs a non-fatal warning for gaps in already-applied versions and raises `ValueError` when a number between two pending versions is neither pending nor applied.
4. **Validate dependencies.** A module docstring line `Depends: 001, 005` is parsed by `MigrationManager._extract_dependencies()`. Every listed version must be in the applied set; otherwise the run raises `ValueError` and stops. An irreversible migration with no `Depends:` line is rejected here even if its metadata declares irreversibility.
5. **Take the lock.** `MigrationTracker.acquire_lock(timeout=300)` uses a `migration_lock` row on SQLite (with atomic stale takeover after `LOCK_STALE_SECONDS = 600`) or PostgreSQL advisory lock key `12345` on a dedicated pinned connection. Ownership is re-checked when the lock is released. A competing run raises `Could not acquire migration lock - another migration may be in progress`.
6. **Check the checksum.** On a real (non-dry) run, an existing history row with a missing or non-string checksum blocks execution, as does a read/hash failure. If the SHA-256 of the current file differs from the recorded checksum, execution is blocked unless a valid, unused `EMERGENCY_MIGRATION_OVERRIDE` token is consumed for that run.
7. **Validate and execute.** `runner.validate_migration_file()` requires `up(db)` and `down(db)` unless the module's docstring declares `MIGRATION_METADATA` with `"irreversible": true`. The source of `up()` is screened for hard-blocked SQL: `DROP TABLE`, `TRUNCATE`, `DELETE` without `WHERE`, `DROP DATABASE`, and `DROP SCHEMA`. `up()` then runs in a transaction that is committed on success and rolled back on error.
8. **Record the outcome.** `running` is written before execution; success sets `completed` with `execution_time_ms`; an exception sets `failed` with `error_message`. The `migration_status:*` cache is invalidated after each change.

`apply_all_pending()` stops at the first failure. Its result dictionary contains `success`, `applied_count`, `failed_count`, `migrations`, `dry_run`, and `total_elapsed_ms`.

Duplicate runs are safe: applied versions are skipped on the next run, so an interrupted batch resumes from the first still-pending version.

## Migration files

Files follow `NNN_descriptive_name.py`, where `NNN` is a zero-padded three-digit version. `cli.create_migration()` reserves the retired numbers `002`–`004` when picking the next version and slugs the description into a safe filename.

A normal migration exports both directions:

```python
"""Add an index for the audit feed.

Depends: 014
"""


def up(db):
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_example ON admin_audit_log(action, created_at)"
    )


def down(db):
    db.execute("DROP INDEX IF EXISTS idx_example")
```

The following files are present in the committed tree:

| Version | File | Purpose (from the module docstring) |
|---|---|---|
| `000` | `000_initial_schema.py` | Create the canonical schema by calling each domain `create_tables(db)` in dependency order. |
| `001` | `001_selftest_noop.py` | No-op used by self-tests that exercise apply and rollback. |
| `002` | `002_artifact_rev.py` | Add `artifacts.rev` for atomic optimistic-concurrency writes. |
| `003` | `003_srv_members_is_temporary.py` | Add `srv_members.is_temporary` to existing databases. |
| `004` | `004_id_identity_defaults.py` | Give PostgreSQL `id` primary keys an identity default. |
| `005` | `005_approved_by_text.py` | Widen `admin_approvals.approved_by` to text for JSON vote lists. |
| `006` | `006_report_queue_indexes.py` | Composite indexes for report moderation queues. |
| `007` | `007_hot_lookup_composite_indexes.py` | Composite indexes for admin audit, message author and server-event reads. |
| `008` | `008_auth_lookup_indexes.py` | Composite indexes for email-token and per-user audit reads. |
| `009` | `009_relationship_lookup_indexes.py` | Composite indexes for friends/pending-request lists. |
| `010` | `010_server_hot_lookup_indexes.py` | Composite indexes for scheduled events and RSVPs. |
| `011` | `011_admin_audit_action_created_index.py` | `(action, created_at)` index for the tuning audit feed. |
| `012` | `012_admin_audit_stats_covering_index.py` | Covering `(created_at, status, action)` index for audit stats. |
| `013` | `013_message_status_receipt_index.py` | Composite index for message read-receipt lists. |
| `014` | `014_webhook_listing_indexes.py` | Composite indexes for channel/server webhook listings. |
| `015` | `015_session_user_revoked_index.py` | Composite index for the hot per-user session lookup paths. |
| `016` | `016_srv_channels_position_index.py` | Composite index for the hot server channel-list query. |
| `017` | `017_saved_searches_user_created_index.py` | Composite index for the hot saved-search list query. |
| `018` | `018_dm_spam_filter_list_index.py` | Composite index for the hot DM-spam filter-list query. |
| `019` | `019_bookmark_list_indexes.py` | Composite indexes for the hot bookmark-list queries. |
| `020` | `020_scheduled_retry_columns.py` | Delivery-retry columns and keyset due index for `msg_scheduled`. |
| `021` | `021_sum_operations_actor_bound_idempotency.py` | Scope PlexiSum operation-id idempotency to the actor. |
| `022` | `022_admin_audit_target_created_index.py` | `(target_type, created_at)` index for audit-log search. |
| `023` | `023_legacy_reports_active_unique.py` | One pending legacy report per (reporter, target). |
| `024` | `024_message_reminders.py` | Per-user message reminders table. |
| `025` | `025_profile_accent_color.py` | Per-user profile accent color column. |
| `026` | `026_channel_bookmarks.py` | Per-user channel shortcuts ("bookmark a channel"). |
| `027` | `027_participant_list_joined_index.py` | Composite index for the hot participant-list query. |
| `028` | `028_saved_snippets.py` | Per-user saved message snippets ("quick replies"). |
| `029` | `029_channel_topic_history.py` | Channel topic history. |
| `030` | `030_edit_history_version_index.py` | Composite index for message edit-history reads and versioning. |
| `031` | `031_custom_status_bridge.py` | Custom-status bridge. |
| `032` | `032_custom_status_emoji.py` | Custom-status emoji column. |
| `033` | `033_saved_search_scope.py` | Saved-search scope column. |
| `034` | `034_pinned_message_index.py` | `msg_pinned.message_id` index for pin lookups in message-history reads. |
| `035` | `035_report_list_keyset_indexes.py` | Composite `(reported_at, id)` indexes for the report queues. |
| `036` | `036_srv_invites_server_revoked_created_index.py` | Composite index for the server invite list. |
| `037` | `037_srv_invites_live_count_indexes.py` | Covering indexes for the live-invite counts. |
| `038` | `038_search_listings_category_members_index.py` | Composite index for category-filtered server discovery. |
| `039` | `039_conversation_activity_index.py` | Activity-ordered expression index for the conversation list. |
| `040` | `040_participants_user_conversation_index.py` | Covering `(user_id, conversation_id)` index for the participant scope reads. |
| `041` | `041_admin_session_last_seen.py` | Admin session `last_seen_at` column for the idle timeout; legacy rows fall back to `created_at`. |

`validator.RETIRED_MIGRATIONS = {"002", "003", "004"}` records that those versions were consolidated into `000`: if an upgraded database has history rows for them but no source file, integrity validation treats the rows as retired rather than missing. Their source files are present in this tree and are checksum-validated like any other migration when present.

## Tracking tables

`schema.create_tables()` creates these tables with `CREATE TABLE IF NOT EXISTS` on both SQLite and PostgreSQL (`src/core/migrations/schema.py`):

| Table | Columns / purpose |
|---|---|
| `migrations_history` | `id`, unique `version`, `name`, `applied_at`, `applied_by`, `execution_time_ms`, `checksum`, `status`, `rollback_sql`, `error_message`, `is_irreversible`, `depends_on`, `metadata`, `created_at`, `updated_at`. Status values written by the code are `running`, `completed`, `failed`, and `rolled_back`. |
| `migration_logs` | `id`, `migration_version` (foreign key to `migrations_history.version`), `level`, `message`, `timestamp`. Written through `MigrationTracker.log_migration()`. |
| `migration_uptime` | `id`, `start_time`, `end_time`, `uptime_seconds`. One session row is started per process per database and reused by later tracker instances. |
| `emergency_override_tokens` | `id`, `token` (SHA-256 hex of the plaintext), `created_at`, `expires_at`, `used_at`, `used_by`, `reason`. |
| `migration_lock` | `lock_key`, `locked_at`, `locked_by`; created for SQLite only. |

Statuses are cached for 15 seconds by `MigrationManager.get_migration_status()` with a per-database key and invalidated after apply/rollback. The admin list response has its own 5-second per-database cache (`src/api/routes/admin/migrations.py`).

## Irreversible migrations

Declare irreversibility and its ordering anchor in the module docstring. The metadata block supplies the `irreversible` flag and the `depends_on` list used by the uptime gate; the separate `Depends:` line is what `validate_dependencies()` checks. Supply both so the gates agree:

```python
"""
Add a search index.

MIGRATION_METADATA:
{"irreversible": true, "depends_on": ["014"]}

Depends: 014
"""


def up(db):
    db.execute("CREATE INDEX IF NOT EXISTS idx_example ON messages(content)")
```

Do not add a fake or destructive `down()` to satisfy validation: `validator.validate_migration_file()` deliberately accepts a missing `down()` only for modules whose metadata declares `irreversible: true`.

`MigrationTracker.can_run_irreversible_migration(version, delay_hours)` applies these rules:

* A valid `EMERGENCY_MIGRATION_OVERRIDE` environment token short-circuits the delay; an invalid token refuses the run.
* Every version in metadata `depends_on` must have status `completed`.
* Uptime is summed from `migration_uptime` sessions that started at or after the last dependency was applied, plus the live elapsed time of the current session. With no dependencies, the reference is the most recently completed migration; with no completed migration at all, the run is refused.
* Required uptime is `delay_hours * 3600` seconds. `MigrationManager.apply_migration()` and the admin routes pass `database.migrations.irreversible_migration_delay_days * 24` (default `7 * 24 = 168` hours). The tracker's own default, used when no value is passed, is also `168` hours.

The override token is checked (peeked) without being consumed on status/summary views and claimed atomically only at execution, so read-only requests never burn a single-use token.

**Where the gate is enforced.** The admin run endpoint calls `MigrationManager.apply_migration()`, which enforces the uptime gate and, for an irreversible non-dry run, requires the request body field `confirmation_text` to equal exactly `THE DATABASE IS BACKED UP`. Admin list and detail responses expose `can_run` / `can_run_reason`. The batch `apply_all_pending()` path used by startup and `python main.py migrate-db` does **not** call the uptime gate; it relies on dependency ordering and the checksum guard instead.

To mint a bypass token, call `POST /api/v1/admin/migrations/emergency-override` with `reason` (1–500 characters) and optional `expires_minutes` (1–1440, default 30). It requires `admin.migrations.execute` plus an approved `migrations.emergency_override` request. The plaintext token is returned once; only its SHA-256 hash is stored. Set it as `EMERGENCY_MIGRATION_OVERRIDE` in the environment of the process that runs the migration. The first valid use marks the row consumed, so replay fails.

Recovery from an irreversible migration that should not have run is a restore from a backup taken before it, not a row deletion: do not manually edit `migrations_history`, because checksum and ordering checks will then fail.

## Rollbacks

* CLI: `PYTHONPATH=src python -m src.core.migrations.cli rollback_migration 001`.
* Admin API: `POST /api/v1/admin/migrations/{version}/rollback`.

`MigrationManager.rollback_migration()` requires the version's history status to be `completed`, finds its file with `validator.get_migration_files()`, takes the same lock as apply, calls `down(db)`, and records status `rolled_back`. A module without `down()` cannot be rolled back, and a module marked irreversible is explicitly refused by the admin route. The admin route additionally requires `admin.migrations.execute`, the `maintenance` scope, an approved `migrations.rollback` request, and the exact confirmation body `{"confirmation": "ROLLBACK MIGRATION"}`.

`000_initial_schema.py` is a special case. Its `down()` drops only tables named in `ROLLBACK_TABLE_ALLOWLIST` (never the migration tracking tables) and refuses to run at all unless `MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK=1` is set in the environment. On PostgreSQL it emits `DROP TABLE ... CASCADE`; on SQLite it orders child tables before parents and does not use `CASCADE`. Take a full backup before attempting this.

## Configuration

Configured under `database.migrations` in `config.yaml`:

```yaml
database:
  migrations:
    # Enforced: days converted to hours (days * 24) by the manager and admin routes.
    irreversible_migration_delay_days: 7

    # Defined in defaults but not read by the committed migration code (see below).
    auto_migrate: true
    migration_dir: /path/that/is/not/used
```

| Key | Default in `src/config_defaults.py` | Actual behaviour |
|---|---|---|
| `irreversible_migration_delay_days` | `7` | Read by `manager.py` and `src/api/routes/admin/migrations.py`; converted to hours for the irreversible gate. |
| `auto_migrate` | `true` | Not read anywhere in `src/`; startup applies migrations unconditionally. |
| `migration_dir` | `<platform config dir>/migrations` | Not read by `MigrationManager`; the migration directory is always `src/core/migrations/migrations/` next to `manager.py`. |

The CLI's database connection is resolved by `src/core/migrations/cli.py::setup_config()`: an already-loaded config wins; otherwise `DATABASE_URL` (`postgres://` / `postgresql://`), then `POSTGRES_HOST` with the `POSTGRES_PORT`/`POSTGRES_USER`/`POSTGRES_PASSWORD`/`POSTGRES_DBNAME`/`POSTGRES_SSLMODE` family, and finally a default SQLite path of `data/plexichat.db`. The `migrate_to_postgres` command force-reloads this resolution between source and target connections so they cannot silently point at the same database.

Related environment variables:

| Variable | Used for |
|---|---|
| `EMERGENCY_MIGRATION_OVERRIDE` | Single-use token that bypasses the irreversible uptime gate and the checksum block. |
| `MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK=1` | Permission to run the destructive `000` rollback. |
| `DATABASE_URL` / `POSTGRES_*` | CLI database connection resolution. See [Database configuration](deployment/configuration/config-database.md). |

## CLI reference

Run these from the project root. `PYTHONPATH=src` puts the `src/` import root on the path (the same root `main.py` adds); without it the module CLI fails with `ModuleNotFoundError: No module named 'utils'`. The module CLI is backed by `src/core/migrations/cli.py`:

```bash
PYTHONPATH=src python -m src.core.migrations.cli create_migration "add users table"
PYTHONPATH=src python -m src.core.migrations.cli list_migrations
PYTHONPATH=src python -m src.core.migrations.cli apply_migrations
PYTHONPATH=src python -m src.core.migrations.cli apply_migrations --dry-run
PYTHONPATH=src python -m src.core.migrations.cli rollback_migration 001
PYTHONPATH=src python -m src.core.migrations.cli validate_migrations
PYTHONPATH=src python -m src.core.migrations.cli migrate_to_postgres --sqlite-path data/plexichat.db
PYTHONPATH=src python -m src.core.migrations.cli migrate_to_postgres --sqlite-path data/plexichat.db --dry-run
```

| Subcommand | Effect |
|---|---|
| `create_migration NAME` | Write a new `NNN_slug.py` template with `up()` and `down()` raising `NotImplementedError`. |
| `list_migrations` | Print applied/pending/failed counts and per-version details. |
| `apply_migrations [--dry-run]` | Apply all pending migrations; `--dry-run` makes no changes. |
| `rollback_migration VERSION` | Roll back one migration; exits `1` on error. |
| `validate_migrations` | Recompute checksums of applied migrations and report mismatches. |
| `migrate_to_postgres --sqlite-path PATH [--dry-run]` | Validate the SQLite source, initialise PostgreSQL via migrations, clone data table by table, then verify row counts. Dry run initialises the schema in a transaction, rolls it back, and skips cloning. |

The server entry point is documented in the [CLI reference](cli/overview.md):

```bash
python main.py migrate-db
python main.py migrate-db --dry-run
```

## Admin API

Routes are registered on the admin router and mounted under `<api_prefix><admin_ui.path>` — `/api/v1/admin` by default (`src/api/config.py`, `src/api/routes/__init__.py`). All migration routes enforce host restriction and an authenticated admin whose role assignments still carry a live granted scope. A migration `version` path parameter must match exactly three digits.

| Method and path | Permission / extra gates | Purpose |
|---|---|---|
| `GET /api/v1/admin/migrations` | `admin.migrations.read` | List applied, pending and failed versions with metadata and `can_run`. |
| `GET /api/v1/admin/migrations/status` | `admin.migrations.read` | Core status plus integrity results and `uptime_tracked`. |
| `GET /api/v1/admin/migrations/{version}` | `admin.migrations.read` | Detail with metadata and that version's log entries. |
| `POST /api/v1/admin/migrations/{version}/run` | `admin.migrations.execute`, approval `migrations.run`, and `confirmation_text: "THE DATABASE IS BACKED UP"` for irreversible non-dry runs | Run one migration; body accepts `dry_run`. |
| `POST /api/v1/admin/migrations/{version}/rollback` | `admin.migrations.execute`, `maintenance`, approval `migrations.rollback`, confirmation `"ROLLBACK MIGRATION"` | Roll one back. |
| `POST /api/v1/admin/migrations/emergency-override` | `admin.migrations.execute`, approval `migrations.emergency_override` | Mint a single-use delay-bypass token. |

Example run request:

```http
POST /api/v1/admin/migrations/001/run
Authorization: Bearer ADMIN_TOKEN
Content-Type: application/json

{"dry_run": true}
```

The UI for these endpoints is `src/api/templates/admin/migrations.html`. Mutations are written to the shared admin audit sink (`src/api/routes/admin/_audit.py`); see [Admin audit logging](admin/audit-logging.md).

## Dry-run mode

`--dry-run` is available on `python main.py migrate-db`, `apply_migrations`, and `migrate_to_postgres`. In the core manager it:

* lists and executes the pending migrations in order;
* skips lock acquisition, checksum/history checks, and all tracker writes;
* runs `up()` inside a transaction that is always rolled back;
* reports `dry_run: true` in the result and exits `0` on success.

Use it in CI and immediately before production deploys. Note that `--dry-run` does not evaluate the irreversible uptime gate: the single-migration `apply_migration()` skips that check entirely when `dry_run` is true.

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| `Could not acquire migration lock` | Another migration run holds the SQLite lock row or PostgreSQL advisory lock. Wait for it to finish; SQLite stale locks are taken over automatically after 600 seconds. |
| `BLOCKED: checksum mismatch with recorded history` | The migration file changed after it was recorded. Restore the committed version, or deliberately consume a valid single-use `EMERGENCY_MIGRATION_OVERRIDE` token. |
| `Migration ... is BLOCKED: recorded history has no checksum` | The history row is untrustworthy. Do not delete it; restore a valid checked-in migration and history record from backup. |
| `Insufficient uptime. Required: ...` | The irreversible gate has not accumulated `irreversible_migration_delay_days * 24` hours. Wait, or mint an emergency override through the admin API. |
| `Migration ... depends on [...] which are not applied` | Apply the dependencies first; the batch runner validates every `Depends:` entry against the applied set. |
| `Gap in applied migration versions` | Informational only; the validator warns but does not block. A genuinely missing version between two pending versions does block. |
| Status appears stale | Core status is cached for 15 seconds per database and the admin list for 5 seconds; both are invalidated after apply/rollback. |
| `Migration 000 rollback refused` | Set `MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK=1` only after taking a full backup. |
| Failure mid-migration | The transaction is rolled back, the history row is set to `failed`, and the batch stops. Fix the cause and re-run `python main.py migrate-db` to resume from the first pending version. |

## Best practices

* Back up the database before running migrations and always before an irreversible migration or rollback.
* Test the migration set in a staging database that mirrors production, then run `validate_migrations` and confirm checksums.
* Keep migration files immutable after release: editing one invalidates its recorded SHA-256 and blocks future runs.
* Use `python main.py migrate-db --dry-run` in CI before a deploy.
* Do not manually delete or edit rows in `migrations_history`; ordering and checksum validation depend on them.

## Related documentation

* [Migration reference](migration-reference.md) — authoritative list of migrations and schema modules.
* [Database reference](database.md) — schema and encrypted-column reference.
* [Database configuration](deployment/configuration/config-database.md) — connection pool and monitoring settings.
* [CLI reference](cli/overview.md) — server entry point and global options.
* [Admin audit logging](admin/audit-logging.md) — where migration mutations are recorded.
* [Security guide](security.md) — production hardening and admin access controls.
