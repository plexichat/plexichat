"""
Migration 025: per-user profile accent color column.

Adds ``user_profiles.accent_color`` backing the decorative profile accent
(a strict ``#RRGGBB`` hex value, validated in ``ProfileManager`` before it is
stored). ``src/core/messaging/schema.py`` is authoritative for fresh installs;
migration 000 never re-runs on existing databases, so long-lived installs
need the additive column applied here. Idempotent on SQLite and PostgreSQL,
following migration 020's pattern.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    if "duplicate column" in message:
        return True
    return "42701" in message or ("already exists" in message and "column" in message)


def up(db):
    """Add ``accent_color`` to ``user_profiles`` when it is not present yet."""
    column_exists = getattr(db, "column_exists", None)
    if column_exists is not None and column_exists("user_profiles", "accent_color"):
        logger.info("Migration 025: user_profiles.accent_color already present")
        return
    ident = require_identifier("accent_color", "column name")
    try:
        db.execute(f"ALTER TABLE user_profiles ADD COLUMN {ident} TEXT")
    except Exception as e:  # pragma: no cover - concurrent migration
        if not _is_duplicate_column_error(e):
            raise
        logger.info("Migration 025: user_profiles.accent_color already present")
        return
    logger.info("Migration 025: added user_profiles.accent_color column")


def down(db):
    """Drop the accent color column (reversible; the value was decorative)."""
    try:
        db.execute("ALTER TABLE user_profiles DROP COLUMN accent_color")
    except Exception as e:  # pragma: no cover - defensive
        lowered = str(e).lower()
        if (
            "no such column" in lowered
            or "duplicate column" in lowered
            or ("column" in lowered and "does not exist" in lowered)
        ):
            return
        raise
