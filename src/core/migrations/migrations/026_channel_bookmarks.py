"""
Migration 026: per-user channel shortcuts ("bookmark a channel").

Adds ``user_channel_bookmarks``: one ordered row per shortcut a user saved to
a server channel they can view, unique per ``(user_id, channel_id)`` so
re-adding is idempotent. The same table is declared in
``src/core/chat_tracking/schema.py`` so fresh installs (migration 000)
converge on the identical shape; ``CREATE TABLE IF NOT EXISTS`` keeps this
migration idempotent on both.
"""

import utils.logger as logger


def up(db):
    """Create the channel-shortcuts table and its per-user order index."""
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS user_channel_bookmarks (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            channel_id INTEGER NOT NULL,
            position INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            UNIQUE(user_id, channel_id)
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_channel_bookmarks_user_position "
        "ON user_channel_bookmarks(user_id, position, id)"
    )
    logger.info("Migration 026: created user_channel_bookmarks table")


def down(db):
    """Drop the channel-shortcuts table this migration created."""
    db.execute("DROP TABLE IF EXISTS user_channel_bookmarks")
    logger.info("Migration 026: dropped user_channel_bookmarks table")
