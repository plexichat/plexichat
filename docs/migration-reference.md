# Migration reference

Plexichat keeps table definitions in domain schema modules and applies an ordered set of numbered migrations on top of them. This page documents the migration set and the migration machinery that is actually committed at `HEAD`. Paths are relative to the backend repository root (`plexichat/`), and every source path named here is a link you can follow.

> **Source of truth.** The authoritative material is the migration modules in `src/core/migrations/migrations/`, the orchestration code in [`manager.py`](../src/core/migrations/manager.py), [`runner.py`](../src/core/migrations/runner.py), [`tracker.py`](../src/core/migrations/tracker.py) and [`validator.py`](../src/core/migrations/validator.py), and the SQLite-to-PostgreSQL conversion in [`src/core/database/core/maintenance.py`](../src/core/database/core/maintenance.py). The committed `.py` files below are the authority: if a prose description and the code disagree, trust the code.

## 1. How migrations are discovered and applied

* [`validator.get_migration_files()`](../src/core/migrations/validator.py) scans `src/core/migrations/migrations/`, takes every `*.py` file except `__init__.py` whose name starts with digits, and sorts the results by numeric version. A file must be named `NNN_descriptive_name.py`.
* [`MigrationManager.get_pending_migrations()`](../src/core/migrations/manager.py) compares those versions with the versions already recorded as applied by [`MigrationTracker`](../src/core/migrations/tracker.py), reads each file to compute a SHA-256 checksum, takes the human-readable name from the filename, and extracts any declared dependencies from the module docstring.
* [`MigrationManager.apply_migration()`](../src/core/migrations/manager.py) validates dependencies and integrity, then [`MigrationRunner`](../src/core/migrations/runner.py) loads the module and calls its `up(db)` (or `down(db)` for rollback). The runner screens migration SQL and refuses destructive patterns such as `DROP DATABASE`, `DROP SCHEMA` and `TRUNCATE migrations_history`.
* `run_migrations(db)` in [`src/core/migrations/__init__.py`](../src/core/migrations/__init__.py) is the public entry point; it delegates to `MigrationManager.apply_all_pending()`. [`src/server/initializer.py`](../src/server/initializer.py) calls it during server startup, so pending migrations are applied when the backend boots.
* Applied versions, start/success/failure records, execution logs, uptime and lock state live in migration-tracking tables (`migrations_history`, `migration_logs`, `migration_uptime`, `emergency_override_tokens`, `migration_lock`). These are deliberately outside the application-table allowlist used by rollback.

Every migration module must export `up(db)`; reversible ones also export `down(db)`. An irreversible migration may omit `down()` only when its module docstring declares `MIGRATION_METADATA` with `"irreversible": true`.

## 2. Migration index

The committed directory contains versions `000` through `041`:

| Version | File | What it does | Reversible |
| --- | --- | --- | --- |
| `000` | [`000_initial_schema.py`](../src/core/migrations/migrations/000_initial_schema.py) | Creates the full canonical schema by calling every domain module's `create_tables(db)` in dependency order. | Guarded (see §4) |
| `001` | [`001_selftest_noop.py`](../src/core/migrations/migrations/001_selftest_noop.py) | No-op used by migration self-tests. | Yes (no-op) |
| `002` | [`002_artifact_rev.py`](../src/core/migrations/migrations/002_artifact_rev.py) | Adds `artifacts.rev` and backfills it from legacy `payload.rev`. | Yes |
| `003` | [`003_srv_members_is_temporary.py`](../src/core/migrations/migrations/003_srv_members_is_temporary.py) | Adds `srv_members.is_temporary NOT NULL DEFAULT 0`. | Yes |
| `004` | [`004_id_identity_defaults.py`](../src/core/migrations/migrations/004_id_identity_defaults.py) | PostgreSQL only: adds an identity default to `id` primary keys that lack one. | No (no-op) |
| `005` | [`005_approved_by_text.py`](../src/core/migrations/migrations/005_approved_by_text.py) | PostgreSQL only: widens `admin_approvals.approved_by` to `TEXT`. | No (no-op) |
| `006` | [`006_report_queue_indexes.py`](../src/core/migrations/migrations/006_report_queue_indexes.py) | Four composite indexes for the report queues. | Yes |
| `007` | [`007_hot_lookup_composite_indexes.py`](../src/core/migrations/migrations/007_hot_lookup_composite_indexes.py) | Three composite indexes for audit/message/event lookups. | Yes |
| `008` | [`008_auth_lookup_indexes.py`](../src/core/migrations/migrations/008_auth_lookup_indexes.py) | Two composite indexes for auth lookups. | Yes |
| `009` | [`009_relationship_lookup_indexes.py`](../src/core/migrations/migrations/009_relationship_lookup_indexes.py) | Three composite indexes for relationship lists. | Yes |
| `010` | [`010_server_hot_lookup_indexes.py`](../src/core/migrations/migrations/010_server_hot_lookup_indexes.py) | Two composite indexes for server/event lookups. | Yes |
| `011` | [`011_admin_audit_action_created_index.py`](../src/core/migrations/migrations/011_admin_audit_action_created_index.py) | Composite `admin_audit_log(action, created_at)` index. | Yes |
| `012` | [`012_admin_audit_stats_covering_index.py`](../src/core/migrations/migrations/012_admin_audit_stats_covering_index.py) | Covering `admin_audit_log(created_at, status, action)` index. | Yes |
| `013` | [`013_message_status_receipt_index.py`](../src/core/migrations/migrations/013_message_status_receipt_index.py) | Composite `msg_message_status(message_id, timestamp)` index. | Yes |
| `014` | [`014_webhook_listing_indexes.py`](../src/core/migrations/migrations/014_webhook_listing_indexes.py) | Two composite `webhook_webhooks` listing indexes. | Yes |
| `015` | [`015_session_user_revoked_index.py`](../src/core/migrations/migrations/015_session_user_revoked_index.py) | Composite index for the hot per-user session lookup paths. | Yes |
| `016` | [`016_srv_channels_position_index.py`](../src/core/migrations/migrations/016_srv_channels_position_index.py) | Composite index for the hot server channel-list query. | Yes |
| `017` | [`017_saved_searches_user_created_index.py`](../src/core/migrations/migrations/017_saved_searches_user_created_index.py) | Composite index for the hot saved-search list query. | Yes |
| `018` | [`018_dm_spam_filter_list_index.py`](../src/core/migrations/migrations/018_dm_spam_filter_list_index.py) | Composite index for the hot DM-spam filter-list query. | Yes |
| `019` | [`019_bookmark_list_indexes.py`](../src/core/migrations/migrations/019_bookmark_list_indexes.py) | Composite indexes for the hot bookmark-list queries. | Yes |
| `020` | [`020_scheduled_retry_columns.py`](../src/core/migrations/migrations/020_scheduled_retry_columns.py) | Delivery-retry columns and keyset due index for `msg_scheduled`. | Yes |
| `021` | [`021_sum_operations_actor_bound_idempotency.py`](../src/core/migrations/migrations/021_sum_operations_actor_bound_idempotency.py) | Scope PlexiSum operation-id idempotency to the actor. | Yes |
| `022` | [`022_admin_audit_target_created_index.py`](../src/core/migrations/migrations/022_admin_audit_target_created_index.py) | Composite `admin_audit_log(target_type, created_at)` index. | Yes |
| `023` | [`023_legacy_reports_active_unique.py`](../src/core/migrations/migrations/023_legacy_reports_active_unique.py) | One pending legacy report per (reporter, target). | Yes |
| `024` | [`024_message_reminders.py`](../src/core/migrations/migrations/024_message_reminders.py) | Per-user message reminders table. | Yes |
| `025` | [`025_profile_accent_color.py`](../src/core/migrations/migrations/025_profile_accent_color.py) | Per-user profile accent color column. | Yes |
| `026` | [`026_channel_bookmarks.py`](../src/core/migrations/migrations/026_channel_bookmarks.py) | Per-user channel shortcuts ("bookmark a channel"). | Yes |
| `027` | [`027_participant_list_joined_index.py`](../src/core/migrations/migrations/027_participant_list_joined_index.py) | Composite index for the hot participant-list query. | Yes |
| `028` | [`028_saved_snippets.py`](../src/core/migrations/migrations/028_saved_snippets.py) | Per-user saved message snippets ("quick replies"). | Yes |
| `029` | [`029_channel_topic_history.py`](../src/core/migrations/migrations/029_channel_topic_history.py) | Channel topic history. | Yes |
| `030` | [`030_edit_history_version_index.py`](../src/core/migrations/migrations/030_edit_history_version_index.py) | Composite index for message edit-history reads and versioning. | Yes |
| `031` | [`031_custom_status_bridge.py`](../src/core/migrations/migrations/031_custom_status_bridge.py) | Custom-status bridge. | No (no-op) |
| `032` | [`032_custom_status_emoji.py`](../src/core/migrations/migrations/032_custom_status_emoji.py) | Custom-status emoji column. | Yes |
| `033` | [`033_saved_search_scope.py`](../src/core/migrations/migrations/033_saved_search_scope.py) | Saved-search scope column. | Yes |
| `034` | [`034_pinned_message_index.py`](../src/core/migrations/migrations/034_pinned_message_index.py) | `msg_pinned(message_id)` index for pin lookups. | Yes |
| `035` | [`035_report_list_keyset_indexes.py`](../src/core/migrations/migrations/035_report_list_keyset_indexes.py) | Composite `(reported_at, id)` indexes for the report queues. | Yes |
| `036` | [`036_srv_invites_server_revoked_created_index.py`](../src/core/migrations/migrations/036_srv_invites_server_revoked_created_index.py) | Composite `srv_invites(server_id, revoked, created_at)` index for the invite list. | Yes |
| `037` | [`037_srv_invites_live_count_indexes.py`](../src/core/migrations/migrations/037_srv_invites_live_count_indexes.py) | Covering `srv_invites` indexes for live-invite counts. | Yes |
| `038` | [`038_search_listings_category_members_index.py`](../src/core/migrations/migrations/038_search_listings_category_members_index.py) | Composite `search_server_listings(category, member_count)` index for discovery. | Yes |
| `039` | [`039_conversation_activity_index.py`](../src/core/migrations/migrations/039_conversation_activity_index.py) | Expression/partial index for the activity-ordered conversation list. | Yes |
| `040` | [`040_participants_user_conversation_index.py`](../src/core/migrations/migrations/040_participants_user_conversation_index.py) | Covering `msg_participants(user_id, conversation_id)` index for the participant scope reads. | Yes |
| `041` | [`041_admin_session_last_seen.py`](../src/core/migrations/migrations/041_admin_session_last_seen.py) | Adds `admin_sessions.last_seen_at` so the documented admin idle timeout is enforceable; legacy rows fall back to `created_at`. | Yes |

## 3. What each migration does

### `000` — Initial schema

`up(db)` iterates a fixed `schema_creators` list in dependency order and calls each creator; an exception from any creator is logged and re-raised, so a failed table group aborts the migration. The creator list covers auth, servers, messaging, relationships, reactions, webhooks, embeds, notifications, threads, presence, settings, features, polls, voice, applications, stickers, soundboard, media, media dedup, media chunked uploads, reports, feedback, avatars, telemetry, search, automod, plexijoin, DSAR, artifacts, admin, DM spam and chat tracking, plus the suite stash and suite sum metadata creators. The media **reference guards** are intentionally last, after every dependent domain table exists; the guard definitions remain owned by [`src/core/media/schema.py`](../src/core/media/schema.py).

Each domain module exposes an idempotent `create_tables(db)` built from `CREATE TABLE IF NOT EXISTS`, so `000` is safe to re-run on a database that already has some tables. Table definitions are authored once in SQLite dialect and converted for PostgreSQL at execution time (see §5). For the full list of tables and their owning modules, read the schema modules themselves (for example [`src/core/auth/schema.py`](../src/core/auth/schema.py)).

### `001` — Self-test no-op

Both `up(db)` and `down(db)` only write a log line. The self-test suite uses this version to exercise the apply and rollback endpoints without changing schema.

### `002` — Artifact revision column

Adds `artifacts.rev INTEGER NOT NULL DEFAULT 0` so the artifact PATCH route can reject stale writes with an atomic `UPDATE ... WHERE id = ? AND rev = ?` instead of a racy payload comparison. It first checks `db.column_exists("artifacts", "rev")`, falls back to `ALTER TABLE ... ADD COLUMN`, and tolerates the concurrent-race duplicate-column error on both SQLite (`duplicate column name`) and PostgreSQL (SQLSTATE `42701`). It then backfills `rev` from the numeric `payload.rev` chain of existing rows; rows without one stay at `0`. `down(db)` drops the column and does not re-encode the backfilled data.

### `003` — Temporary server membership flag

Adds `srv_members.is_temporary INTEGER NOT NULL DEFAULT 0`. The column had been added to the servers module schema after `000` was already recorded as applied on long-lived databases, so joins failed with `table srv_members has no column named is_temporary`. Fresh installs already have the column and skip the `ALTER`; older ones get it with the default `0` (permanent), which is correct for every pre-existing row. `down(db)` drops the column.

### `004` — PostgreSQL identity defaults

PostgreSQL only (`db.type == "postgres"`). It queries `information_schema` for single-column integer `id` primary keys that have neither an identity nor a default, validates each identifier against a strict regex, and runs `ALTER TABLE ... ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY`. `GENERATED BY DEFAULT` preserves explicit IDs such as snowflakes. `down(db)` is a no-op: removing the identity would re-break inserts that omit `id`.

### `005` — Text approval votes

PostgreSQL only. The approval flow stores a JSON array of admin IDs in `admin_approvals.approved_by`, but the column used to be `BIGINT`, so every vote failed with `invalid input syntax for type bigint`. This migration widens the column to `TEXT USING approved_by::text` after confirming its current type; SQLite is dynamically typed and needs no change. `down(db)` is a no-op because narrowing would discard the vote list.

### `006`–`019`, `022`, `027`, `030`, `034`–`040` — Index migrations

The versions in this group add composite indexes. They all use `CREATE INDEX IF NOT EXISTS`, so they are idempotent on both SQLite and PostgreSQL, and their `down(db)` functions drop only the indexes the migration created. The index sets are:

| Version | Indexes (name on table) |
| --- | --- |
| `006` | `idx_message_reports_status_reported_at`, `idx_user_reports_status_reported_at`, `idx_message_reports_reporter_message_status`, `idx_user_reports_reporter_reported_status` |
| `007` | `idx_srv_audit_server_created`, `idx_msg_messages_author_created`, `idx_srv_events_server_status_start` |
| `008` | `idx_auth_email_tokens_user_type_created`, `idx_auth_audit_user_timestamp` |
| `009` | `idx_rel_friends_user_created`, `idx_rel_requests_recipient_status_created`, `idx_rel_requests_sender_status_created` |
| `010` | `idx_srv_events_server_start`, `idx_srv_event_rsvps_event_created` |
| `011` | `idx_admin_audit_action_created` |
| `012` | `idx_admin_audit_created_status_action` |
| `013` | `idx_msg_status_message_timestamp` |
| `014` | `idx_webhook_channel_created`, `idx_webhook_server_created` |
| `015` | `idx_auth_sessions_user_revoked` |
| `016` | `idx_srv_channels_server_deleted_position` |
| `017` | `idx_saved_searches_user_created` |
| `018` | `idx_dm_spam_filters_user_enabled_created` |
| `019` | `idx_bookmark_user_created`, `idx_bookmark_user_conv_created` |
| `022` | `idx_admin_audit_target_created` |
| `027` | `idx_msg_participants_conv_joined` |
| `030` | `idx_msg_edit_history_message_version` |
| `034` | `idx_msg_pinned_message` |
| `035` | `idx_message_reports_reported_at_id`, `idx_user_reports_reported_at_id` |
| `036` | `idx_srv_invites_server_revoked_created` |
| `037` | `idx_srv_invites_inviter_revoked_expires`, `idx_srv_invites_server_revoked_expires` |
| `038` | `idx_search_listings_category_members` |
| `039` | `idx_msg_conversations_activity` (expression index on `COALESCE(last_message_at, created_at) DESC, id DESC` partial `WHERE deleted = 0`) |
| `040` | `idx_msg_participants_user_conv` |

Migrations `008`–`020`, `022`, `025`, `027`, `030`, `032`–`040` pass every index, table and column identifier through `require_identifier()` from [`src/core/security/hardening/identifiers.py`](../src/core/security/hardening/identifiers.py) before interpolating it into DDL. These indexes mirror the authoritative definitions in the domain schemas, so fresh installs and upgraded databases converge on the same shape; the motivation for each is documented in the corresponding migration module docstring.

## 4. Rollback rules

Only migrations with a `down(db)` can be rolled back, and the admin rollback endpoint refuses irreversible ones outright. Rollback of `000` is special and deliberately dangerous:

* It is **refused unless** `MIGRATIONS_ALLOW_DESTRUCTIVE_ROLLBACK=1` is set in the environment (`DESTRUCTIVE_ROLLBACK_ENV_VAR` in [`000_initial_schema.py`](../src/core/migrations/migrations/000_initial_schema.py)). Without it, `down(db)` raises immediately.
* Even when enabled, it drops **only** tables in `ROLLBACK_TABLE_ALLOWLIST` in that file. Migration-tracking tables and any other non-allow-listed table are left untouched and logged as protected.
* On PostgreSQL it emits `DROP TABLE IF EXISTS "<name>" CASCADE`; on SQLite it uses `PRAGMA foreign_key_list` to order children before parents (SQLite has no `DROP TABLE ... CASCADE`). A partially failed drop is reported as a failure rather than a success.

Use that rollback only on disposable databases. For ordinary operations prefer `rollback_migration` on a specific indexed migration (for example `006`) via the CLI or admin API below.

## 5. SQLite versus PostgreSQL schema conversion

Schemas are authored once in SQLite dialect; `Database.convert_schema()` in [`src/core/database/core/maintenance.py`](../src/core/database/core/maintenance.py) rewrites them to PostgreSQL dialect on demand. The conversion is deliberately surgical (type names and a few well-defined constructs, never string literals or comments):

* `BLOB` → `BYTEA`.
* `INTEGER` → `BIGINT` (snowflake IDs need 64 bits).
* `INTEGER PRIMARY KEY AUTOINCREMENT` → `BIGINT PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY`.
* A bare `INTEGER PRIMARY KEY` → the same identity form. In SQLite that spelling is the rowid alias and assigns an ID; plain `BIGINT PRIMARY KEY` would have no default and break inserts that omit the ID.
* `BOOLEAN DEFAULT 0` / `1` → `BOOLEAN DEFAULT FALSE` / `TRUE`.

`TIMESTAMP` is already portable and is kept as a no-op anchor. Note that `GENERATED BY DEFAULT` still accepts explicit IDs, and migration `004` repairs databases created before the bare-`INTEGER PRIMARY KEY` conversion existed.

## 6. Operating migrations

### Command line

The CLI lives in [`src/core/migrations/cli.py`](../src/core/migrations/cli.py) and is invoked as a module:

```bash
# Inspect state
python -m src.core.migrations.cli list_migrations
python -m src.core.migrations.cli validate_migrations

# Apply pending migrations (simulate first with --dry-run)
python -m src.core.migrations.cli apply_migrations --dry-run
python -m src.core.migrations.cli apply_migrations

# Roll back one version
python -m src.core.migrations.cli rollback_migration 006

# Author a new migration file
python -m src.core.migrations.cli create_migration add_foo_index
```

When running inside the published container, prefix these with `docker compose exec backend` (or the appropriate service name). Moving an existing SQLite database to PostgreSQL is a separate procedure: `python -m src.core.migrations.cli migrate_to_postgres --sqlite-path data/plexichat.db` (add `--dry-run` to initialise the target schema without cloning rows). See [`src/core/migrations/README.md`](../src/core/migrations/README.md) and the [PostgreSQL migration guide](deployment/postgres-migration.md). Related operational guidance is in the [admin operations guide](admin/operations.md).

### Admin API

The admin router is mounted under the configured API prefix (default `/api/v1`) and admin path (default `/admin`), so the routes are:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/v1/admin/migrations` | List migrations with status, metadata and logs. |
| `GET` | `/api/v1/admin/migrations/status` | Counts of applied/pending/failed plus integrity and uptime. |
| `GET` | `/api/v1/admin/migrations/{version}` | Detail for one version. |
| `POST` | `/api/v1/admin/migrations/{version}/run` | Run one migration. |
| `POST` | `/api/v1/admin/migrations/{version}/rollback` | Roll one migration back. |
| `POST` | `/api/v1/admin/migrations/emergency-override` | Mint a short-lived override token for gated operations. |

Read routes require the `admin.migrations.read` permission and a live admin scope; run requires `admin.migrations.execute` plus an approved request, and irreversible migrations additionally require the confirmation text `THE DATABASE IS BACKED UP` unless the request is a dry run. Rollback requires `admin.migrations.execute`, the elevated `maintenance` scope, an approved `migrations.rollback` request and an explicit destructive-action confirmation. Host restriction is checked on every route. The handlers are in [`src/api/routes/admin/migrations.py`](../src/api/routes/admin/migrations.py).

## 7. Integrity and history

`validate_migrations()` (CLI) and `validate_migration_integrity()` (manager) re-read and SHA-256 each completed migration file and compare the digest with the recorded checksum in `migrations_history`. A missing file or mismatched checksum is reported as a mismatch rather than silently ignored. For upgraded databases whose history rows refer to versions no longer on disk, `RETIRED_MIGRATIONS` in [`validator.py`](../src/core/migrations/validator.py) currently lists `002`, `003` and `004`: their records are treated as retired instead of missing. In the committed tree those three modules are present and runnable, so they are documented as ordinary migrations above.

## 8. Related documentation

* [Documentation index](index.md) and [database guide](database.md)
* [Configuration reference](configuration.md) and [general migration operations](migrations.md)
* [Admin operations](admin/operations.md) and [PostgreSQL migration](deployment/postgres-migration.md)
