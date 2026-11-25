"""
Migration 020: delivery-retry columns and keyset due index for msg_scheduled.

``src/core/messaging/schema.py`` is authoritative for fresh installs; migration
000 never re-runs on existing databases, so long-lived installs need these
additive columns applied here. ``attempts``/``next_retry_at`` back the bounded
retry policy in ``ScheduledMessageService`` and ``idx_msg_sched_due`` serves its
keyset due-scan. All DDL is idempotent on SQLite and PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


COLUMNS = (
    ("attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("next_retry_at", "INTEGER"),
)

INDEXES = (
    ("idx_msg_sched_due", "msg_scheduled", ("status", "scheduled_at", "id")),
)


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    if "duplicate column" in message:
        return True
    return "42701" in message or ("already exists" in message and "column" in message)


def up(db):
    column_exists = getattr(db, "column_exists", None)
    for name, definition in COLUMNS:
        ident = require_identifier(name, "column name")
        if column_exists is not None and column_exists("msg_scheduled", name):
            continue
        try:
            db.execute(
                f"ALTER TABLE msg_scheduled ADD COLUMN {ident} {definition}"
            )
        except Exception as e:  # pragma: no cover - concurrent migration
            if not _is_duplicate_column_error(e):
                raise
    for index_name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(index_name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(c, 'column name') for c in columns)})"
        )
    logger.info("Migration 020: scheduled retry columns and due index ready")


def down(db):
    for index_name, _table, _columns in INDEXES:
        try:
            db.execute(
                f"DROP INDEX IF EXISTS {require_identifier(index_name, 'index name')}"
            )
        except Exception:  # pragma: no cover - defensive
            pass
