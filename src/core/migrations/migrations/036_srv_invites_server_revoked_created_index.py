"""
Migration 036: composite index for the server invite list.

The invite listing (``InviteOpsMixin.get_invites``) reads one server's live
invites newest-first, paged::

    SELECT * FROM srv_invites WHERE server_id = ? AND revoked = 0
    ORDER BY created_at DESC LIMIT ? OFFSET ?

``srv_invites`` only had single-column indexes on ``code``, ``server_id`` and
``channel_id``. The planner seeks the server's rows through the ``server_id``
index, filters ``revoked`` row by row, then materialises a temporary B-tree
to sort every matching row (``USE TEMP B-TREE FOR ORDER BY``) before it can
return the first page -- and expired-but-unrevoked rows are never reaped, so
that sort grows without bound. A composite index whose leading columns are
the equality filters and whose trailing column is the sort key serves the
filter and the order in one ordered scan that stops at the page limit.

The definition mirrors the authoritative one in the servers schema so fresh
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
        "idx_srv_invites_server_revoked_created",
        "srv_invites",
        ("server_id", "revoked", "created_at"),
    ),
)


def up(db):
    """Create the srv_invites server/revoked/created index (idempotent)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 036: created %d invite-list index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
