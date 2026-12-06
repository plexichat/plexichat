"""
Migration 027: composite index for the hot participant-list query.

The conversation member list reads every participant of one conversation in
join order (``ParticipantRepository.get_all_by_conversation``)::

    SELECT * FROM msg_participants WHERE conversation_id = ? ORDER BY joined_at

This list is not only read when a member panel opens: the typing, presence and
message-broadcast fan-out paths resolve a conversation's participants on every
event, so the query runs hot. ``msg_participants`` only has equality indexes on
``conversation_id`` (single column and paired with ``user_id``). The planner
seeks one conversation and then materialises a temporary B-tree to order it
(``USE TEMP B-TREE FOR ORDER BY``) on every read. A composite index whose
leading column is the equality filter and whose trailing column is the sort key
serves the filter and the order in one ordered scan.

The definition mirrors the authoritative one in the messaging schema so fresh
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
        "idx_msg_participants_conv_joined",
        "msg_participants",
        ("conversation_id", "joined_at"),
    ),
)


def up(db):
    """Create the composite participant-list index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info(
        "Migration 027: created %d participant-list index(es)", len(INDEXES)
    )


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
