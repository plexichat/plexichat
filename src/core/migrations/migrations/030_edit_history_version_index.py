"""
Migration 030: composite index for message edit-history reads and versioning.

The edit-history read fetches the newest versions of one message:

    SELECT id, message_id, editor_id, old_content, old_content_encrypted,
           edit_timestamp, version_number
    FROM msg_edit_history
    WHERE message_id = ?
    ORDER BY version_number DESC
    LIMIT ?

and recording an edit first asks for the next version number:

    SELECT MAX(version_number) as max_version
    FROM msg_edit_history
    WHERE message_id = ?

``msg_edit_history`` only has single-column indexes on ``message_id`` and
``editor_id``. The message index finds the rows but cannot provide version
order, so the planner materialises a temporary B-tree over the message's
entire history before the LIMIT can discard anything
(``USE TEMP B-TREE FOR ORDER BY``), and the MAX aggregate scans every version
on every edit. A composite index whose leading column is the equality filter
and whose trailing column is the version number serves both as an ordered
index seek: the read stops after the bounded number of rows and MAX is read
from the index.

This definition mirrors the authoritative one in the messaging schema so fresh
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
        "idx_msg_edit_history_message_version",
        "msg_edit_history",
        ("message_id", "version_number"),
    ),
)


def up(db):
    """Create the composite edit-history index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 030: created %d edit-history index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
