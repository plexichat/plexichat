"""
Migration 33: saved-search scope column.

A saved search keeps the message-search scope it was created under
(``channel``, ``server`` or ``global``) so re-running it restores the same
mode. ``saved_searches`` was created by the initial schema without the column;
fresh installs declare it in ``src/core/search/schema.py`` while long-lived
databases get it here. Idempotent on SQLite and PostgreSQL, following
migration 025's pattern.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    if "duplicate column" in message:
        return True
    return "42701" in message or ("already exists" in message and "column" in message)


def up(db):
    """Add ``scope`` to ``saved_searches`` when it is not present yet."""
    column_exists = getattr(db, "column_exists", None)
    if column_exists is not None and column_exists("saved_searches", "scope"):
        logger.info("Migration 33: saved_searches.scope already present")
        return
    ident = require_identifier("scope", "column name")
    try:
        db.execute(
            f"ALTER TABLE saved_searches ADD COLUMN {ident} "
            "TEXT NOT NULL DEFAULT 'global'"
        )
    except Exception as e:  # pragma: no cover - concurrent migration
        if not _is_duplicate_column_error(e):
            raise
        logger.info("Migration 33: saved_searches.scope already present")
        return
    logger.info("Migration 33: added saved_searches.scope column")


def down(db):
    """Drop the scope column (reversible; only the saved scope is lost)."""
    try:
        db.execute("ALTER TABLE saved_searches DROP COLUMN scope")
    except Exception as e:  # pragma: no cover - defensive
        lowered = str(e).lower()
        if (
            "no such column" in lowered
            or "duplicate column" in lowered
            or ("column" in lowered and "does not exist" in lowered)
        ):
            return
        raise
