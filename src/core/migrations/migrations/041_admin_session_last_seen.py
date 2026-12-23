"""
Migration 041: admin_sessions.last_seen_at for the idle timeout.

``admin_ui.security.session.timeout_idle_minutes`` is declared in
``config_defaults`` and documented as the admin session idle timeout, but
``admin_sessions`` had no activity column: ``SessionMixin.validate_session``
could only enforce the absolute ``expires_at``, so an unused admin bearer
stayed valid for the whole absolute lifetime.

Fresh installs declare the column in ``src/core/admin/schema.py``; databases
created before this migration get it here. Existing rows are left NULL on
purpose: the reader treats ``COALESCE(last_seen_at, created_at)`` as the last
activity, which is the only conservative value known for a legacy session and
never makes an old row look fresher than it is. Idempotent on SQLite and
PostgreSQL, following migration 033's pattern.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


COLUMN = "last_seen_at"


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    if "duplicate column" in message:
        return True
    return "42701" in message or ("already exists" in message and "column" in message)


def up(db):
    """Add ``last_seen_at`` to ``admin_sessions`` when it is not present yet."""
    column_exists = getattr(db, "column_exists", None)
    if column_exists is not None and column_exists("admin_sessions", COLUMN):
        logger.info("Migration 41: admin_sessions.last_seen_at already present")
        return
    ident = require_identifier(COLUMN, "column name")
    try:
        db.execute(f"ALTER TABLE admin_sessions ADD COLUMN {ident} INTEGER")
    except Exception as e:  # pragma: no cover - concurrent migration
        if not _is_duplicate_column_error(e):
            raise
        logger.info("Migration 41: admin_sessions.last_seen_at already present")
        return
    logger.info("Migration 41: added admin_sessions.last_seen_at column")


def down(db):
    """Drop the activity column (reversible; idle history is lost)."""
    try:
        db.execute("ALTER TABLE admin_sessions DROP COLUMN last_seen_at")
    except Exception as e:  # pragma: no cover - defensive
        lowered = str(e).lower()
        if (
            "no such column" in lowered
            or "duplicate column" in lowered
            or ("column" in lowered and "does not exist" in lowered)
        ):
            return
        raise
