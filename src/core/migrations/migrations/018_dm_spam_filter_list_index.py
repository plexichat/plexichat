"""
Migration 018: composite index for the hot DM-spam filter-list query.

The antispam detector loads a recipient's enabled stored filters on every
direct message, in a deterministic ``created_at, id`` order::

    SELECT * FROM dm_spam_filters
    WHERE user_id = ? AND enabled = 1 ORDER BY created_at ASC, id ASC

``dm_spam_filters`` only has single-column indexes on ``user_id`` and
``target_user_id``. The user index finds the rows, but the planner then
materialises a temporary B-tree to order them (``USE TEMP B-TREE FOR ORDER BY``)
on every message scanned. A composite index whose leading columns are the
equality filters and whose trailing columns are the sort keys serves the whole
query in one ordered scan.

This definition mirrors the authoritative one in the DM-spam schema so fresh
installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


# (index name, table name, ordered columns). All entries are static literals;
# the identifiers are still passed through require_identifier at the point of
# use so the DDL identifier guard audit does not need an allowlist exception.
INDEXES = (
    (
        "idx_dm_spam_filters_user_enabled_created",
        "dm_spam_filters",
        ("user_id", "enabled", "created_at", "id"),
    ),
)


def up(db):
    """Create the composite DM-spam filter-list index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 018: created %d filter-list index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
