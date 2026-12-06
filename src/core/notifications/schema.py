"""
Notification database schema - Table definitions for notifications module.
"""

import utils.logger as logger

from src.core.database.core.schema_splitter import split_sql_statements


SCHEMA = """
-- Notifications table
CREATE TABLE IF NOT EXISTS notif_notifications (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    sender_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    conversation_id INTEGER NOT NULL,
    server_id INTEGER,
    channel_id INTEGER,
    thread_id INTEGER,
    mention_type TEXT NOT NULL DEFAULT 'user',
    content_preview TEXT NOT NULL DEFAULT '',
    content_preview_encrypted TEXT,
    read INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    UNIQUE(user_id, message_id),
    -- Notifications carry message content previews. Without cascades, deleting
    -- the account, the sender or the underlying message left those previews
    -- orphaned in the database (and, where foreign keys are enforced, blocked
    -- the parent delete outright). src.core.erasure still scrubs them
    -- explicitly so older installs are covered; these cascades stop new ones
    -- from accumulating residue in the first place.
    FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE,
    FOREIGN KEY (sender_id) REFERENCES auth_users(id) ON DELETE CASCADE,
    FOREIGN KEY (message_id) REFERENCES msg_messages(id) ON DELETE CASCADE,
    FOREIGN KEY (conversation_id) REFERENCES msg_conversations(id) ON DELETE CASCADE
);

-- Notifications indexes
CREATE INDEX IF NOT EXISTS idx_notif_user ON notif_notifications(user_id);
CREATE INDEX IF NOT EXISTS idx_notif_user_read ON notif_notifications(user_id, read);
-- The unread tray filters user_id + read and orders by created_at; the
-- two-column index still needs a sort, this one serves the list in order.
CREATE INDEX IF NOT EXISTS idx_notif_user_read_created
    ON notif_notifications(user_id, read, created_at);
CREATE INDEX IF NOT EXISTS idx_notif_user_server ON notif_notifications(user_id, server_id);
-- Per-server unread counts filter user_id + server_id + read=0.
CREATE INDEX IF NOT EXISTS idx_notif_user_server_read
    ON notif_notifications(user_id, server_id, read);
CREATE INDEX IF NOT EXISTS idx_notif_user_channel ON notif_notifications(user_id, channel_id);
-- Per-channel unread counts filter user_id + channel_id + read=0.
CREATE INDEX IF NOT EXISTS idx_notif_user_channel_read
    ON notif_notifications(user_id, channel_id, read);
-- Per-thread unread counts filter user_id + thread_id + read=0.
CREATE INDEX IF NOT EXISTS idx_notif_user_thread_read
    ON notif_notifications(user_id, thread_id, read);
CREATE INDEX IF NOT EXISTS idx_notif_message ON notif_notifications(message_id);
CREATE INDEX IF NOT EXISTS idx_notif_created ON notif_notifications(created_at);
-- The feed lists a user notifications newest-first; serve the sort.
CREATE INDEX IF NOT EXISTS idx_notif_user_created ON notif_notifications(user_id, created_at);
-- Conversation-scoped feeds filter user_id + conversation_id and order by created_at.
CREATE INDEX IF NOT EXISTS idx_notif_user_conv_created
    ON notif_notifications(user_id, conversation_id, created_at);

-- User notification settings (global and per-server)
CREATE TABLE IF NOT EXISTS notif_settings (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    server_id INTEGER,
    level TEXT NOT NULL DEFAULT 'all',
    dm_notifications INTEGER NOT NULL DEFAULT 1,
    suppress_everyone INTEGER NOT NULL DEFAULT 0,
    suppress_roles INTEGER NOT NULL DEFAULT 0,
    mobile_push INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(user_id, server_id)
);

-- Settings indexes
CREATE INDEX IF NOT EXISTS idx_notif_settings_user ON notif_settings(user_id);
CREATE INDEX IF NOT EXISTS idx_notif_settings_user_server ON notif_settings(user_id, server_id);

-- Channel notification overrides
CREATE TABLE IF NOT EXISTS notif_channel_overrides (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    level TEXT NOT NULL DEFAULT 'all',
    muted_until INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE(user_id, channel_id)
);

-- Channel overrides indexes
CREATE INDEX IF NOT EXISTS idx_notif_channel_user ON notif_channel_overrides(user_id);
CREATE INDEX IF NOT EXISTS idx_notif_channel_channel ON notif_channel_overrides(channel_id);

-- Unread tracking per conversation
CREATE TABLE IF NOT EXISTS notif_unread (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    conversation_id INTEGER NOT NULL,
    server_id INTEGER,
    channel_id INTEGER,
    unread_count INTEGER NOT NULL DEFAULT 0,
    mention_count INTEGER NOT NULL DEFAULT 0,
    last_read_message_id INTEGER,
    updated_at INTEGER NOT NULL,
    UNIQUE(user_id, conversation_id)
);

-- Unread indexes
CREATE INDEX IF NOT EXISTS idx_notif_unread_user ON notif_unread(user_id);
CREATE INDEX IF NOT EXISTS idx_notif_unread_user_server ON notif_unread(user_id, server_id);
CREATE INDEX IF NOT EXISTS idx_notif_unread_conv ON notif_unread(conversation_id);
-- The read/write path looks up a single (user_id, conversation_id) row.
CREATE INDEX IF NOT EXISTS idx_notif_unread_user_conv
    ON notif_unread(user_id, conversation_id);
-- The badge aggregate sums both counters for one user on every notification
-- poll. Mark-read clamps counters to zero instead of deleting the row, so a
-- user keeps one notif_unread row per conversation ever seen; the plain
-- user_id index makes the badge read proportional to that whole history even
-- though zero rows add nothing to the sum. This partial covering index holds
-- only rows that can still contribute, keeping the aggregate proportional to
-- the live unread set. Both counter columns are in the index so the SUM never
-- touches the table.
CREATE INDEX IF NOT EXISTS idx_notif_unread_user_nonzero
    ON notif_unread(user_id, unread_count, mention_count)
    WHERE unread_count > 0 OR mention_count > 0;
"""


def create_tables(db):
    """Create all notification tables."""
    statements = split_sql_statements(SCHEMA)

    for statement in statements:
        if statement:
            try:
                converted = (
                    db.convert_schema(statement)
                    if hasattr(db, "convert_schema")
                    else statement
                )
                db.execute(converted)
            except Exception as e:
                logger.error(f"Failed to execute schema statement: {e}")
                raise

    logger.info("Notification tables created successfully")
