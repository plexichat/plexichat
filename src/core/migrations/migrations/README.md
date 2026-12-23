# Database migrations

This document describes the migration directory layout, schema policy, and file conventions for Plexichat database migrations.

## Overview

The directory holds the ordered migration set `000` through `041`. Migration `000` creates the full canonical schema, so fresh installations are deterministic; the numbered migrations after it upgrade databases that already exist. The sequence currently ends at `041_admin_session_last_seen.py`:

| Version | File | Purpose |
|---------|------|---------|
| `000` | `000_initial_schema.py` | Create the complete canonical schema from module schema definitions. |
| `001` | `001_selftest_noop.py` | No-op migration for self-tests that exercise apply and rollback behavior. |
| `002`–`029` | `NNN_*.py` | Ordered schema upgrades (columns, tables and indexes). See `docs/migration-reference.md` for the per-version index. |
| `030` | `030_edit_history_version_index.py` | Composite index for message edit-history reads and versioning. |
| `031` | `031_custom_status_bridge.py` | No-op bridge that keeps the sequence contiguous after the custom-status series was pruned; the column lives in `032`. |
| `032` | `032_custom_status_emoji.py` | Add `pres_custom_status.emoji`. |
| `033` | `033_saved_search_scope.py` | Add `saved_searches.scope`. |
| `034` | `034_pinned_message_index.py` | Index `msg_pinned.message_id` for pin lookups. |
| `035` | `035_report_list_keyset_indexes.py` | Composite `(reported_at, id)` indexes for the report queues. |
| `036` | `036_srv_invites_server_revoked_created_index.py` | Composite index for the server invite list. |
| `037` | `037_srv_invites_live_count_indexes.py` | Covering indexes for the live-invite counts. |
| `038` | `038_search_listings_category_members_index.py` | Composite index for category-filtered server discovery. |
| `039` | `039_conversation_activity_index.py` | Expression/partial index for the activity-ordered conversation list. |
| `040` | `040_participants_user_conversation_index.py` | Covering `(user_id, conversation_id)` index for the participant scope reads. |
| `041` | `041_admin_session_last_seen.py` | Add `admin_sessions.last_seen_at` for the documented admin idle timeout. |

The migration runner discovers every `NNN_*.py` file in this directory except `__init__.py`, sorted by numeric version. See `get_migration_files()` in `plexichat/src/core/migrations/validator.py`.

## Schema policy

Module schema definitions are authoritative for fresh installations: `000_initial_schema.py` imports each module's `create_tables` function and runs them in dependency order.

`CREATE TABLE IF NOT EXISTS` does not add columns to a table that already exists, so a schema change that must reach already-deployed databases is also shipped as a numbered migration (for example `032_custom_status_emoji.py` and `033_saved_search_scope.py`). Add the column or index to the module schema file for new databases, and add the guarded `ALTER TABLE ... ADD COLUMN` or `CREATE INDEX IF NOT EXISTS` migration for existing ones.

The authoritative schema creator is `plexichat/src/core/migrations/migrations/000_initial_schema.py`; its `up()` calls each module's `create_tables` function in dependency order.

## Naming and format

Name migration files with the pattern `NNN_descriptive_name.py`, where `NNN` is a zero-padded version number.

Each migration file must export:

*   `up(db)` — apply the migration.
*   `down(db)` — roll back the migration.

For irreversible migrations, you may omit `down()`, but you must declare `MIGRATION_METADATA` in the module docstring with `"irreversible": true`. The validator accepts a missing `down()` only in that case. See `validate_migration_file()` in `plexichat/src/core/migrations/validator.py`.

Example for an irreversible migration:

```python
"""
Add search index.

MIGRATION_METADATA:
{"irreversible": true}
"""

def up(db):
    db.execute("CREATE INDEX ...")
```

Do not add a fake or destructive no-op `down()` function to satisfy validation.

The runner screens migration SQL before execution and blocks dangerous patterns such as `DROP DATABASE`, `DROP SCHEMA`, and `TRUNCATE migrations_history`. See `MigrationRunner._screen_migration_sql()` in `plexichat/src/core/migrations/runner.py`.

## Retired versions and stale cache

`RETIRED_MIGRATIONS` in `plexichat/src/core/migrations/validator.py` lists `002`, `003` and `004`. Those versions were once consolidated into migration `000` and their source files deleted, so upgraded databases can carry history rows for versions whose files are absent. Integrity checks treat such rows as retired rather than missing.

In the committed tree the files are present again (`002_artifact_rev.py`, `003_srv_members_is_temporary.py`, `004_id_identity_defaults.py`) and apply like any other migration; the retired set only keeps older history rows valid.

Compiled artifacts for retired versions can linger in `migrations/__pycache__/`, for example a `002_*.pyc` left over from a deleted module. The loader reads only explicit `.py` paths, so these files never execute, but you should remove them to avoid confusion:

```bash
rm -rf src/core/migrations/migrations/__pycache__
```

The loader warns about stale artifacts at startup via `warn_stale_pycache()` in `plexichat/src/core/migrations/validator.py`.

The `create_migration` helper accounts for retired versions when it computes the next version number, so a new migration never reuses `002` through `004`.

## Rollback for the initial schema

Rolling back `000` is destructive: it drops all application tables listed in `ROLLBACK_TABLE_ALLOWLIST` in `plexichat/src/core/migrations/migrations/000_initial_schema.py`. Migration tracking tables are never dropped.

You must set the environment variable `MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK=1` before `down()` runs. Otherwise the rollback is refused. The drop order handles foreign key dependencies on SQLite, and uses `CASCADE` on PostgreSQL.

## Related code

*   `plexichat/src/core/migrations/manager.py` — discovery, ordering, and execution
*   `plexichat/src/core/migrations/runner.py` — transaction handling and SQL screening
*   `plexichat/src/core/migrations/validator.py` — file validation and version ordering
*   `plexichat/src/core/migrations/tracker.py` — history and locking
