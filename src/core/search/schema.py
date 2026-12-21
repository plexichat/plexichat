"""
Search database schema - Table definitions for search module.

Includes FTS5 virtual tables for full-text search and discovery tables.
"""

import utils.logger as logger

from src.core.database.core.schema_splitter import split_sql_statements


SCHEMA = """
-- Message search FTS5 virtual table
CREATE VIRTUAL TABLE IF NOT EXISTS search_messages_fts USING fts5(
    message_id UNINDEXED,
    content,
    author_id UNINDEXED,
    author_username,
    conversation_id UNINDEXED,
    server_id UNINDEXED,
    channel_id UNINDEXED,
    created_at UNINDEXED,
    has_attachments UNINDEXED,
    has_embeds UNINDEXED,
    has_links UNINDEXED,
    mentions UNINDEXED,
    is_pinned UNINDEXED,
    attachment_types UNINDEXED,
    tokenize='porter unicode61'
);

-- User search FTS5 virtual table
CREATE VIRTUAL TABLE IF NOT EXISTS search_users_fts USING fts5(
    user_id UNINDEXED,
    username,
    display_name,
    is_bot UNINDEXED,
    tokenize='porter unicode61'
);

-- Server search FTS5 virtual table
CREATE VIRTUAL TABLE IF NOT EXISTS search_servers_fts USING fts5(
    server_id UNINDEXED,
    name,
    description,
    tags,
    category UNINDEXED,
    member_count UNINDEXED,
    is_public UNINDEXED,
    tokenize='porter unicode61'
);

-- Message index metadata (for tracking indexed messages)
CREATE TABLE IF NOT EXISTS search_message_index (
    message_id INTEGER PRIMARY KEY,
    conversation_id INTEGER NOT NULL,
    server_id INTEGER,
    channel_id INTEGER,
    author_id INTEGER NOT NULL,
    indexed_at INTEGER NOT NULL,
    updated_at INTEGER,
    source_updated_at INTEGER
);

-- User index metadata
CREATE TABLE IF NOT EXISTS search_user_index (
    user_id INTEGER PRIMARY KEY,
    indexed_at INTEGER NOT NULL,
    updated_at INTEGER
);

-- Server index metadata
CREATE TABLE IF NOT EXISTS search_server_index (
    server_id INTEGER PRIMARY KEY,
    indexed_at INTEGER NOT NULL,
    updated_at INTEGER
);

-- Server discovery listings
CREATE TABLE IF NOT EXISTS search_server_listings (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL UNIQUE,
    category TEXT NOT NULL,
    description TEXT,
    tags TEXT,
    member_count INTEGER NOT NULL DEFAULT 0,
    online_count INTEGER NOT NULL DEFAULT 0,
    verification_level TEXT NOT NULL DEFAULT 'none',
    is_verified INTEGER NOT NULL DEFAULT 0,
    is_partnered INTEGER NOT NULL DEFAULT 0,
    listed_at INTEGER NOT NULL,
    bumped_at INTEGER NOT NULL,
    bump_count INTEGER NOT NULL DEFAULT 0,
    listed_by INTEGER NOT NULL
);

-- Server categories
CREATE TABLE IF NOT EXISTS search_categories (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    icon TEXT,
    position INTEGER NOT NULL DEFAULT 0
);

-- Bump history (for cooldown tracking)
CREATE TABLE IF NOT EXISTS search_bump_history (
    id INTEGER PRIMARY KEY,
    server_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    bumped_at INTEGER NOT NULL
);

-- Search history (for suggestions)
CREATE TABLE IF NOT EXISTS search_history (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    query TEXT NOT NULL,
    search_type TEXT NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0,
    searched_at INTEGER NOT NULL
);

-- Saved searches table
-- ``scope`` records the message-search scope the query was saved under
-- (channel, server or global) so re-running it restores the same mode.
CREATE TABLE IF NOT EXISTS saved_searches (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    query TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'global',
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES auth_users(id) ON DELETE CASCADE
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_search_msg_conv ON search_message_index(conversation_id);
CREATE INDEX IF NOT EXISTS idx_search_msg_server ON search_message_index(server_id);
CREATE INDEX IF NOT EXISTS idx_search_msg_author ON search_message_index(author_id);
CREATE INDEX IF NOT EXISTS idx_search_msg_source_updated ON search_message_index(source_updated_at);
CREATE INDEX IF NOT EXISTS idx_search_listings_category ON search_server_listings(category);
CREATE INDEX IF NOT EXISTS idx_search_listings_bumped ON search_server_listings(bumped_at DESC);
CREATE INDEX IF NOT EXISTS idx_search_listings_members ON search_server_listings(member_count DESC);
-- The discovery browse filters one category and orders by member count
-- (DiscoveryManager.list_public_servers). The single-column category and
-- member_count indexes serve only one half each, so the planner seeks the
-- category rows and then temp-sorts them. This composite serves the equality
-- filter and the order in one scan (read backwards for the DESC order).
-- Migration 038 adds it to existing databases.
CREATE INDEX IF NOT EXISTS idx_search_listings_category_members
    ON search_server_listings(category, member_count);
CREATE INDEX IF NOT EXISTS idx_search_bump_server ON search_bump_history(server_id);
CREATE INDEX IF NOT EXISTS idx_search_bump_user ON search_bump_history(user_id);
CREATE INDEX IF NOT EXISTS idx_search_history_user ON search_history(user_id);
CREATE INDEX IF NOT EXISTS idx_saved_searches_user ON saved_searches(user_id);
-- The saved-search tray filters by user_id and orders by created_at DESC, id
-- DESC (SavedSearchesRepository.get_all). The single-column user index leaves
-- a temporary B-tree for that sort; this composite serves the filter and the
-- order in one ordered scan. Migration 017 adds it to existing databases.
CREATE INDEX IF NOT EXISTS idx_saved_searches_user_created
    ON saved_searches(user_id, created_at, id);
"""


DEFAULT_CATEGORIES = [
    ("gaming", "Gaming", "Servers for gamers and gaming communities", "gamepad", 1),
    ("music", "Music", "Music discussion, sharing, and listening parties", "music", 2),
    ("entertainment", "Entertainment", "Movies, TV shows, anime, and more", "film", 3),
    (
        "education",
        "Education",
        "Learning, studying, and academic communities",
        "book",
        4,
    ),
    ("science", "Science & Tech", "Science, technology, and programming", "flask", 5),
    (
        "creative",
        "Creative",
        "Art, design, writing, and creative projects",
        "palette",
        6,
    ),
    ("social", "Social", "General hangout and social communities", "users", 7),
    ("sports", "Sports", "Sports discussion and fan communities", "trophy", 8),
    ("finance", "Finance", "Investing, trading, and financial discussion", "chart", 9),
    ("other", "Other", "Everything else", "grid", 10),
]


def create_tables(db):
    """Create all search tables including FTS5 virtual tables."""
    db_type = getattr(db, "type", "sqlite")

    statements = split_sql_statements(SCHEMA)

    for statement in statements:
        if statement:
            try:
                # Robustly skip SQLite-specific VIRTUAL TABLE statements on Postgres
                if db_type == "postgres" and "VIRTUAL" in statement.upper():
                    logger.debug(
                        f"Skipping SQLite-specific statement on Postgres: {statement[:50]}..."
                    )
                    continue

                converted = (
                    db.convert_schema(statement)
                    if hasattr(db, "convert_schema")
                    else statement
                )
                db.execute(converted)
            except Exception as e:
                if "already exists" not in str(e).lower():
                    logger.error(f"Failed to execute schema statement: {e}")
                    raise

    _seed_categories(db)

    logger.info("Search tables created successfully")


def _seed_categories(db):
    """Seed default categories if not present."""
    existing = db.fetch_one("SELECT COUNT(*) as count FROM search_categories")
    if existing and existing["count"] > 0:
        return

    for cat_id, name, description, icon, position in DEFAULT_CATEGORIES:
        try:
            db.insert_or_ignore(
                "search_categories",
                ["id", "name", "description", "icon", "position"],
                (cat_id, name, description, icon, position),
            )
        except Exception as e:
            logger.warning(f"Failed to seed category {cat_id}: {e}")
