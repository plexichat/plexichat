"""
Migration 028: per-user saved message snippets ("quick replies").

Adds ``user_snippets``: a private library of reusable composer text owned by
one user, with a short display name and timestamps. The same table is declared
in ``src/core/chat_tracking/schema.py`` so fresh installs (migration 000)
converge on the identical shape; ``CREATE TABLE IF NOT EXISTS`` keeps this
migration idempotent on both SQLite and PostgreSQL.
"""

import utils.logger as logger


def up(db):
    """Create the snippet library table and its per-user list index."""
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS user_snippets (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_user_snippets_user_name "
        "ON user_snippets(user_id, name, id)"
    )
    logger.info("Migration 028: created user_snippets table")


def down(db):
    """Drop the snippet library table this migration created."""
    db.execute("DROP TABLE IF EXISTS user_snippets")
    logger.info("Migration 028: dropped user_snippets table")
