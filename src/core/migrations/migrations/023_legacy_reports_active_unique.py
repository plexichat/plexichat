"""
Migration 023: one pending legacy report per (reporter, target).

The report routes de-duplicate submissions with a check-then-insert
(``find_open_message_report`` / ``find_open_user_report``, then insert), so
two workers handling the same double-submitted request could both pass the
check before either committed and both insert a pending row. The unified
``reports`` table already closes that race with the partial unique index
``idx_reports_active_reporter_target``; the legacy ``message_reports`` and
``user_reports`` tables had no database arbiter.

This migration adds the same partial unique indexes for the legacy tables.
Rows the race already duplicated are collapsed first: the earliest pending
row per (reporter, target) stays pending and later duplicates are marked
``dismissed`` (the status the route returns for an already-submitted
report), so the unique index can be created on databases that already hold
duplicates. ``CREATE UNIQUE INDEX IF NOT EXISTS`` keeps the migration
idempotent on SQLite and PostgreSQL, and the partial predicate means a
fresh report is still allowed once the previous one leaves ``pending``.
"""

MESSAGE_DEDUPE_SQL = (
    "UPDATE message_reports SET status = 'dismissed' "
    "WHERE status = 'pending' AND id NOT IN ("
    "SELECT MIN(id) FROM message_reports WHERE status = 'pending' "
    "GROUP BY reporter_id, message_id)"
)

USER_DEDUPE_SQL = (
    "UPDATE user_reports SET status = 'dismissed' "
    "WHERE status = 'pending' AND id NOT IN ("
    "SELECT MIN(id) FROM user_reports WHERE status = 'pending' "
    "GROUP BY reporter_id, reported_user_id)"
)

INDEXES = (
    (
        "idx_message_reports_active_reporter_message",
        "CREATE UNIQUE INDEX IF NOT EXISTS "
        "idx_message_reports_active_reporter_message "
        "ON message_reports(reporter_id, message_id) "
        "WHERE status = 'pending'",
    ),
    (
        "idx_user_reports_active_reporter_reported",
        "CREATE UNIQUE INDEX IF NOT EXISTS "
        "idx_user_reports_active_reporter_reported "
        "ON user_reports(reporter_id, reported_user_id) "
        "WHERE status = 'pending'",
    ),
)


def up(db):
    """Collapse racily duplicated pending rows, then add the unique indexes."""
    db.execute(MESSAGE_DEDUPE_SQL)
    db.execute(USER_DEDUPE_SQL)
    for _name, ddl in INDEXES:
        db.execute(ddl)


# Full drop statements built from the same literal index names, so ``down``
# never interpolates an identifier into SQL. Every name above is a module
# constant, never request input, and building the string here keeps that
# visible to the SQL-identifier audit.
DROP_INDEX_SQL = tuple(f'DROP INDEX IF EXISTS "{name}"' for name, _ddl in INDEXES)


def down(db):
    """Drop only the unique indexes this migration created.

    Rows marked ``dismissed`` by the dedupe stay dismissed: they were
    duplicate submissions the routes meant to suppress, and there is no
    reliable way to tell which dismissed rows were human decisions.
    """
    for statement in DROP_INDEX_SQL:
        try:
            db.execute(statement)
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
