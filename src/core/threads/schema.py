"""
Thread database schema - Table definitions for threads module.
"""

import utils.logger as logger

from src.core.database.core.schema_splitter import split_sql_statements


SCHEMA = """
-- Threads table
CREATE TABLE IF NOT EXISTS thread_threads (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL,
    server_id INTEGER NOT NULL,
    owner_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    name_encrypted TEXT,
    thread_type TEXT NOT NULL DEFAULT 'public',
    state TEXT NOT NULL DEFAULT 'active',
    parent_message_id INTEGER,
    auto_archive_duration INTEGER NOT NULL DEFAULT 1440,
    message_count INTEGER DEFAULT 0,
    member_count INTEGER DEFAULT 0,
    slowmode_interval_ms INTEGER DEFAULT 0,
    slowmode_updated_by INTEGER,
    slowmode_updated_at INTEGER,
    created_at INTEGER NOT NULL,
    archived_at INTEGER,
    last_message_at INTEGER,
    locked INTEGER DEFAULT 0,
    deleted INTEGER DEFAULT 0,
    conversation_id INTEGER
);

-- Thread indexes
CREATE INDEX IF NOT EXISTS idx_thread_channel ON thread_threads(channel_id);
CREATE INDEX IF NOT EXISTS idx_thread_server ON thread_threads(server_id);
CREATE INDEX IF NOT EXISTS idx_thread_owner ON thread_threads(owner_id);
CREATE INDEX IF NOT EXISTS idx_thread_parent_message ON thread_threads(parent_message_id);
CREATE INDEX IF NOT EXISTS idx_thread_conversation ON thread_threads(conversation_id);
-- Note: idx_thread_state and idx_thread_type removed - low cardinality, rarely queried alone
-- Composite covering indexes for the channel listing queries. The active and
-- archived listings filter on (channel_id, state, deleted) and then order by a
-- fourth column; with only the single-column indexes above SQLite had to build
-- a TEMP B-tree for every ORDER BY. These let the equality filters and the
-- sort resolve from the index itself.
CREATE INDEX IF NOT EXISTS idx_thread_active_listing ON thread_threads(channel_id, state, deleted, last_message_at DESC);
CREATE INDEX IF NOT EXISTS idx_thread_archived_listing ON thread_threads(channel_id, state, deleted, archived_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_thread_archived_at ON thread_threads(archived_at);
CREATE INDEX IF NOT EXISTS idx_thread_last_message ON thread_threads(last_message_at);

-- Thread members table
CREATE TABLE IF NOT EXISTS thread_members (
    thread_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    joined_at INTEGER NOT NULL,
    last_read_message_id INTEGER,
    muted INTEGER DEFAULT 0,
    PRIMARY KEY (thread_id, user_id)
);

-- Thread member indexes
-- PRIMARY KEY (thread_id, user_id) already indexes thread_id lookups; only the
-- reverse user_id lookup needs a separate index.
CREATE INDEX IF NOT EXISTS idx_thread_member_user ON thread_members(user_id);

-- Thread messages table (links to messaging module conversations)
CREATE TABLE IF NOT EXISTS thread_messages (
    id INTEGER PRIMARY KEY,
    thread_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

-- Thread message indexes
-- Thread message history pages by ``message_id`` (the cursor column), so the
-- thread-scoped index must carry it: with only ``thread_id`` SQLite built a
-- TEMP B-tree over every reply in the thread before applying LIMIT. The
-- composite also covers the old thread-only prefix and the exact
-- (thread_id, message_id) lookup in remove_message().
CREATE INDEX IF NOT EXISTS idx_thread_msg_thread_message
    ON thread_messages(thread_id, message_id);
-- Recount queries read MAX(created_at) for one thread.
CREATE INDEX IF NOT EXISTS idx_thread_msg_thread_created
    ON thread_messages(thread_id, created_at);
CREATE INDEX IF NOT EXISTS idx_thread_msg_message ON thread_messages(message_id);
CREATE INDEX IF NOT EXISTS idx_thread_msg_user ON thread_messages(user_id);
-- Cross-thread recency.
CREATE INDEX IF NOT EXISTS idx_thread_msg_created ON thread_messages(created_at);
"""


def create_tables(db):
    """Create all thread tables."""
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

    logger.info("Thread tables created successfully")
