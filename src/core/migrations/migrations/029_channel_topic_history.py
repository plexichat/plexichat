"""
Migration 029: channel topic history.

Adds ``srv_channel_topic_history``: one row per recorded channel topic change
(``channel_id``, ``topic_encrypted``, ``changed_by``, ``changed_at``), so a
topic that was overwritten or cleared can still be inspected afterwards. The
same table is declared in ``src/core/servers/schema.py`` so fresh installs
(migration 000) converge on the identical shape; ``CREATE TABLE IF NOT EXISTS``
keeps this migration idempotent on both SQLite and PostgreSQL.
"""

import utils.logger as logger


def up(db):
    """Create the topic-history table and its per-channel read index."""
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS srv_channel_topic_history (
            id INTEGER PRIMARY KEY,
            channel_id INTEGER NOT NULL,
            topic_encrypted TEXT,
            changed_by INTEGER NOT NULL,
            changed_at INTEGER NOT NULL,
            FOREIGN KEY (channel_id) REFERENCES srv_channels(id) ON DELETE CASCADE,
            FOREIGN KEY (changed_by) REFERENCES auth_users(id) ON DELETE CASCADE
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_srv_channel_topic_history_channel "
        "ON srv_channel_topic_history(channel_id, changed_at)"
    )
    logger.info("Migration 029: created srv_channel_topic_history table")


def down(db):
    """Drop the topic-history table this migration created."""
    db.execute("DROP TABLE IF EXISTS srv_channel_topic_history")
    logger.info("Migration 029: dropped srv_channel_topic_history table")
