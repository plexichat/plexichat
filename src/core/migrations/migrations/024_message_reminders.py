"""
Migration 024: per-user message reminders table.

Adds ``user_reminders`` backing the "remind me about this message" feature:
one row per reminder a user sets on a message they can read, with the due
instant stored as epoch milliseconds (``due_at``) and due-ness computed at
read time. The same table is declared in the messaging module schema so
fresh installs (migration 000) converge on the identical shape;
``CREATE TABLE IF NOT EXISTS`` keeps this migration idempotent on both.
"""

import utils.logger as logger


def up(db):
    """Create the user_reminders table and its due-order index."""
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS user_reminders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            message_id INTEGER NOT NULL,
            conversation_id INTEGER NOT NULL,
            due_at INTEGER NOT NULL,
            channel_id INTEGER,
            preset TEXT NOT NULL DEFAULT 'custom',
            created_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_reminder_user_due "
        "ON user_reminders(user_id, due_at, id)"
    )
    logger.info("Migration 024: created user_reminders table")


def down(db):
    """Drop the reminders table this migration created."""
    db.execute("DROP TABLE IF EXISTS user_reminders")
    logger.info("Migration 024: dropped user_reminders table")
