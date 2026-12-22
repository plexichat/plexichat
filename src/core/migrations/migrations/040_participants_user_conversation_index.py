"""
Migration 040: covering (user_id, conversation_id) index on msg_participants.

Every hot path that asks "which conversations does this user participate in"
filters ``msg_participants`` by ``user_id`` and reads only ``conversation_id``:

* message-list visibility (the per-page gate in the message history route)
  runs ``conversation_id IN (SELECT conversation_id FROM msg_participants
  WHERE user_id = ?)`` once per page;
* search scoping reads the same set before filtering hits;
* the DM/sidebar list joins participants on ``c.id = p.conversation_id``
  with ``p.user_id = ?``.

``idx_msg_participants_user`` finds the rows but each one costs a table
lookup to fetch ``conversation_id``; on a user participating in thousands of
conversations that is a per-request random-read pass. The reverse composite
``(user_id, conversation_id)`` covers the projection, and lets the
conversation-list join probe by both columns instead of materialising every
match. The forward ``(conversation_id, user_id)`` unique index already serves
the opposite direction, so this is purely the missing reverse order.

This definition mirrors the authoritative one in the messaging schema so
fresh installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


INDEX_NAME = "idx_msg_participants_user_conv"
INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_msg_participants_user_conv "
    "ON msg_participants(user_id, conversation_id)"
)


def up(db):
    """Create the participant user/conversation covering index (idempotent)."""
    db.execute(INDEX_DDL)
    logger.info("Migration 040: created participant user/conversation index")


def down(db):
    """Drop only the index this migration created."""
    try:
        db.execute(
            f"DROP INDEX IF EXISTS {require_identifier(INDEX_NAME, 'index name')}"
        )
    except Exception:  # pragma: no cover - defensive, index may be gone
        pass
