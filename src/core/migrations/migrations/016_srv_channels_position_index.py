"""
Migration 016: composite index for the hot server channel-list query.

The channel list on every guild/channel view reads the live channels of a
server through a ``server_id`` filter with a ``deleted`` predicate, ordered by
``position``::

    SELECT * FROM srv_channels WHERE server_id = ? AND deleted = 0 ORDER BY position
    SELECT * FROM srv_channels WHERE server_id = ? AND deleted = 0 AND channel_type = ? ORDER BY position

``srv_channels`` only has single-column indexes on ``server_id``,
``category_id``, ``conversation_id`` and ``deleted``. None of them provides
``position`` order, so the planner either full-scans the table or seeks through
an equality index and then materialises a temporary B-tree to sort the result
(``USE TEMP B-TREE FOR ORDER BY``) on every channel-list read. A composite index
whose leading columns are the equality filters and whose trailing column is the
sort key serves the whole query in one ordered scan.

This definition mirrors the authoritative one in the servers schema so fresh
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
        "idx_srv_channels_server_deleted_position",
        "srv_channels",
        ("server_id", "deleted", "position"),
    ),
)


def up(db):
    """Create the composite channel-list index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 016: created %d channel-list index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
