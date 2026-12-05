"""
Migration 017: composite index for the hot saved-search list query.

The saved-search tray reads the live saved searches of a user through a
``user_id`` filter, ordered by ``created_at DESC, id DESC``::

    SELECT id, user_id, name, query, created_at FROM saved_searches
    WHERE user_id = ? ORDER BY created_at DESC, id DESC

``saved_searches`` only has a single-column index on ``user_id``. It finds the
user's rows, but the planner then materialises a temporary B-tree to order them
(``USE TEMP B-TREE FOR ORDER BY``) on every list read. A composite index whose
leading column is the equality filter and whose trailing columns are the
sort keys serves the whole query in one ordered scan.

This definition mirrors the authoritative one in the search schema so fresh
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
        "idx_saved_searches_user_created",
        "saved_searches",
        ("user_id", "created_at", "id"),
    ),
)


def up(db):
    """Create the composite saved-search list index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 017: created %d saved-search list index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
