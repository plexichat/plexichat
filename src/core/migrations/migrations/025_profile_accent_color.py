"""
Migration 025: optional per-user profile accent colour.

Adds ``user_profiles.accent_color`` (a lowercase ``#RRGGBB`` string or NULL).
``src/core/messaging/schema.py`` is authoritative for fresh installs; migration
000 never re-runs on existing databases, so long-lived installs need this
additive column applied here. The column is nullable and defaults to NULL, so
every existing row keeps its current appearance. ``ALTER TABLE ... ADD COLUMN``
is guarded by ``column_exists`` plus a duplicate-column fallback, keeping the
migration idempotent on SQLite and PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


COLUMN = ("accent_color", "TEXT")


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    if "duplicate column" in message:
        return True
    return "42701" in message or ("already exists" in message and "column" in message)


def up(db):
    """Add the nullable accent colour column if it is missing."""
    column_exists = getattr(db, "column_exists", None)
    name, definition = COLUMN
    ident = require_identifier(name, "column name")
    if column_exists is not None and column_exists("user_profiles", name):
        logger.info("Migration 025: user_profiles.%s already present", name)
        return
    try:
        db.execute(f"ALTER TABLE user_profiles ADD COLUMN {ident} {definition}")
    except Exception as e:  # pragma: no cover - concurrent migration
        if not _is_duplicate_column_error(e):
            raise
    logger.info("Migration 025: user_profiles.accent_color ready")


def down(db):
    """Drop the accent colour column where the engine supports it."""
    try:
        db.execute("ALTER TABLE user_profiles DROP COLUMN accent_color")
    except Exception as e:  # pragma: no cover - engine without DROP COLUMN
        logger.warning("Migration 025: could not drop accent_color: %s", e)
