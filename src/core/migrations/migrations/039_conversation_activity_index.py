"""
Migration 039: activity-ordered expression index for the conversation list.

The DM/sidebar list (``ConversationRepository.get_user_conversations``, served
by ``GET /users/@me/channels``) pages a user's conversations newest-activity
first::

    SELECT c.*, (SELECT COUNT(*) FROM msg_participants
                 WHERE conversation_id = c.id) AS participant_count
    FROM msg_conversations c
    INNER JOIN msg_participants p ON c.id = p.conversation_id
    WHERE p.user_id = ? AND c.deleted = 0
    ORDER BY COALESCE(c.last_message_at, c.created_at) DESC, c.id DESC
    LIMIT ?

No plain column index can serve that ORDER BY: the sort key is the COALESCE
expression, so SQLite walks ``msg_conversations`` through the only index it can
scan (``updated_at``), probes the participant row for every conversation and
materialises every match in a temporary B-tree before applying LIMIT. On a
large deployment each sidebar load is therefore a full pass over the
conversation table plus a full sort.

An expression index on the exact sort key -- partial on ``deleted = 0``, the
only ``msg_conversations`` filter the list applies -- lets the planner walk
rows already in page order and stop at LIMIT. Both SQLite (3.9+) and
PostgreSQL support expression and partial indexes. The DDL is static: no
identifier or expression is interpolated.

This definition mirrors the authoritative one in the messaging schema so
fresh installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


INDEX_NAME = "idx_msg_conversations_activity"
INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_msg_conversations_activity "
    "ON msg_conversations(COALESCE(last_message_at, created_at) DESC, id DESC) "
    "WHERE deleted = 0"
)


def up(db):
    """Create the conversation activity expression index (idempotent)."""
    db.execute(INDEX_DDL)
    logger.info("Migration 039: created conversation activity index")


def down(db):
    """Drop only the index this migration created."""
    try:
        db.execute(
            f"DROP INDEX IF EXISTS {require_identifier(INDEX_NAME, 'index name')}"
        )
    except Exception:  # pragma: no cover - defensive, index may be gone
        pass
