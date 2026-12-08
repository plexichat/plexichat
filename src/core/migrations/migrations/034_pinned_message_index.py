"""
Migration 034: index pin lookups by message.

Every message-history read hydrates pin state by filtering ``msg_pinned`` on
``message_id`` alone (the batched page enrichment, the single-message probe and
unpin). The table only had ``UNIQUE(conversation_id, message_id)`` plus a
conversation index, and neither can serve a predicate that does not bind
``conversation_id`` as its leading column, so the planner scanned the whole pin
table on each page. A dedicated ``message_id`` index turns those reads into an
index seek.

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
INDEXES = (("idx_msg_pinned_message", "msg_pinned", ("message_id",)),)


def up(db):
    """Create the pin message index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 034: created %d pin index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
