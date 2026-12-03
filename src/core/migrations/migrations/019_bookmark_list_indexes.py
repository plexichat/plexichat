"""
Migration 019: composite indexes for the hot bookmark-list queries.

The bookmark tray reads a user's bookmarks newest-first, optionally narrowed to
one conversation (``BookmarkService.list_bookmarks``)::

    SELECT * FROM user_bookmarks WHERE user_id = ? ORDER BY created_at DESC LIMIT ?
    SELECT * FROM user_bookmarks
    WHERE user_id = ? AND conversation_id = ? ORDER BY created_at DESC LIMIT ?

``user_bookmarks`` only has single-column indexes on ``user_id``, ``message_id``
and ``conversation_id``. The user index finds the rows, but the planner then
materialises a temporary B-tree to order them (``USE TEMP B-TREE FOR ORDER BY``)
on every list read, and the conversation index does the same for scoped reads.
Composite indexes whose leading columns are the equality filters and whose
trailing columns are the sort keys serve both lists in one ordered scan.

These definitions mirror the authoritative ones in the messaging schema so
fresh installs and already-migrated databases converge on the same shape.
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
        "idx_bookmark_user_created",
        "user_bookmarks",
        ("user_id", "created_at", "id"),
    ),
    (
        "idx_bookmark_user_conv_created",
        "user_bookmarks",
        ("user_id", "conversation_id", "created_at", "id"),
    ),
)


def up(db):
    """Create the composite bookmark-list indexes (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 019: created %d bookmark-list index(es)", len(INDEXES))


def down(db):
    """Drop only the indexes this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
