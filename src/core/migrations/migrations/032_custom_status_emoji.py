"""
Migration 032: custom-status emoji column.

Adds ``pres_custom_status.emoji`` - the single optional emoji attached to a
user's custom status, validated by ``src/core/presence/validation.py`` before
it is stored. ``src/core/presence/schema.py`` is authoritative for fresh
installs; migration 000 never re-runs on existing databases, so long-lived
installs whose ``pres_custom_status`` predates the column need it applied
here. The column is nullable with no default, so every existing custom status
keeps its text and simply gains no emoji. Idempotent on SQLite and
PostgreSQL, following migration 025's pattern.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


TABLE = "pres_custom_status"
COLUMN = ("emoji", "TEXT")


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    if "duplicate column" in message:
        return True
    return "42701" in message or ("already exists" in message and "column" in message)


def up(db):
    """Add ``pres_custom_status.emoji`` when it is not present yet."""
    column_exists = getattr(db, "column_exists", None)
    name, definition = COLUMN
    if column_exists is not None and column_exists(TABLE, name):
        logger.info("Migration 032: %s.%s already present", TABLE, name)
        return
    table_ident = require_identifier(TABLE, "table name")
    column_ident = require_identifier(name, "column name")
    try:
        db.execute(f"ALTER TABLE {table_ident} ADD COLUMN {column_ident} {definition}")
    except Exception as e:  # pragma: no cover - concurrent migration
        if not _is_duplicate_column_error(e):
            raise
        logger.info("Migration 032: %s.%s already present", TABLE, name)
        return
    logger.info("Migration 032: added %s.%s column", TABLE, name)


def down(db):
    """Drop the emoji column (reversible; the emoji is decorative)."""
    table_ident = require_identifier(TABLE, "table name")
    column_ident = require_identifier(COLUMN[0], "column name")
    try:
        db.execute(f"ALTER TABLE {table_ident} DROP COLUMN {column_ident}")
    except Exception as e:  # pragma: no cover - defensive
        lowered = str(e).lower()
        if (
            "no such column" in lowered
            or "duplicate column" in lowered
            or ("column" in lowered and "does not exist" in lowered)
        ):
            return
        raise
