"""
Chat tracking database schema - Table definitions for chat tracking module.
"""

import utils.logger as logger

from src.core.database.core.schema_splitter import split_sql_statements


SCHEMA = """
-- Webhook retry queue table
-- Kept in lockstep with src/core/webhooks/retry.py (WebhookRetryQueue):
-- the tracker stores per-attempt delivery metadata (event type, endpoint
-- URL, ephemeral signing headers, response status and delivery time) so
-- retries can redeliver without losing delivery context.
CREATE TABLE IF NOT EXISTS webhook_retry_queue (
    id INTEGER PRIMARY KEY,
    webhook_id INTEGER NOT NULL,
    event_type TEXT,
    payload TEXT NOT NULL,
    endpoint_url TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_retry_at INTEGER NOT NULL,
    last_error TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    metadata TEXT,
    response_status INTEGER,
    delivered_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    -- Bounded claim lease: owner token + expiry (see webhooks/retry.py).
    claimed_by TEXT,
    lease_expires_at INTEGER
);

-- Webhook retry queue indexes
CREATE INDEX IF NOT EXISTS idx_wh_retry_webhook ON webhook_retry_queue(webhook_id);
CREATE INDEX IF NOT EXISTS idx_wh_retry_next ON webhook_retry_queue(next_retry_at);
-- Retry worker filters status and orders by next_retry_at.
CREATE INDEX IF NOT EXISTS idx_wh_retry_status_next
    ON webhook_retry_queue(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_wh_retry_status ON webhook_retry_queue(status);

-- Push notification tokens table
-- SECURITY: `token`, `p256dh` and `auth` hold ENC:v1 encrypted envelopes;
-- `token_index` is the keyed blind index used for lookups on the plaintext.
CREATE TABLE IF NOT EXISTS push_tokens (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    token TEXT NOT NULL,
    token_index TEXT,
    platform TEXT NOT NULL,
    device_id TEXT,
    app_version TEXT,
    p256dh TEXT,
    auth TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_used_at INTEGER,
    UNIQUE(user_id, token)
);

-- Push tokens indexes
CREATE INDEX IF NOT EXISTS idx_push_token_user ON push_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_push_token_platform ON push_tokens(platform);
-- Push fan-out filters platform and user.
CREATE INDEX IF NOT EXISTS idx_push_token_platform_user
    ON push_tokens(platform, user_id);
CREATE INDEX IF NOT EXISTS idx_push_token_index ON push_tokens(token_index);

-- Cross-node push delivery claims. delivery_key is a primary key, so an
-- insert-or-ignore is an atomic single-winner claim shared by every
-- worker using this database. expires_at is epoch MILLISECONDS: an
-- undelivered lease is reclaimed once it lapses, while a completed claim
-- is retained (then pruned) so a replayed event cannot re-deliver.
CREATE TABLE IF NOT EXISTS push_delivery_claims (
    delivery_key TEXT PRIMARY KEY,
    claimed_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    delivered_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_push_delivery_claims_expires
    ON push_delivery_claims(expires_at);

-- Last chat tracking table
CREATE TABLE IF NOT EXISTS user_last_chat (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL UNIQUE,
    conversation_id INTEGER NOT NULL,
    last_message_id INTEGER,
    scroll_position INTEGER,
    updated_at INTEGER NOT NULL
);

-- Last chat indexes
CREATE INDEX IF NOT EXISTS idx_last_chat_user ON user_last_chat(user_id);

-- Recent chat history table
CREATE TABLE IF NOT EXISTS user_recent_chats (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    conversation_id INTEGER NOT NULL,
    accessed_at INTEGER NOT NULL,
    unread_count INTEGER NOT NULL DEFAULT 0
);

-- Recent chats indexes
CREATE INDEX IF NOT EXISTS idx_recent_chats_user ON user_recent_chats(user_id);
CREATE INDEX IF NOT EXISTS idx_recent_chats_user_conv ON user_recent_chats(user_id, conversation_id);

-- Per-user ordered channel shortcuts ("bookmark a channel"). Kept in
-- lockstep with migration 026 and src/core/chat_tracking/channel_bookmarks.py:
-- UNIQUE(user_id, channel_id) makes re-adding idempotent, and position is
-- the stored display order.
CREATE TABLE IF NOT EXISTS user_channel_bookmarks (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    channel_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(user_id, channel_id)
);

-- Channel shortcuts indexes
CREATE INDEX IF NOT EXISTS idx_channel_bookmarks_user_position
    ON user_channel_bookmarks(user_id, position, id);

-- Per-user saved snippets ("quick replies"). Kept in lockstep with
-- the user_snippets migration and src/core/chat_tracking/snippets.py:
-- content is private composer text, so every read is scoped by user_id.
CREATE TABLE IF NOT EXISTS user_snippets (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Snippet library indexes
CREATE INDEX IF NOT EXISTS idx_user_snippets_user_name
    ON user_snippets(user_id, name, id);
"""


def create_chat_tracking_tables(db):
    """Create all chat tracking tables."""
    statements = split_sql_statements(SCHEMA)

    for statement in statements:
        if statement:
            try:
                # Convert schema types for PostgreSQL compatibility (INTEGER -> BIGINT, etc.)
                converted = (
                    db.convert_schema(statement)
                    if hasattr(db, "convert_schema")
                    else statement
                )
                db.execute(converted)
            except Exception as e:
                logger.error(f"Failed to execute schema statement: {e}")
                raise

    logger.info("Chat tracking tables created successfully")
