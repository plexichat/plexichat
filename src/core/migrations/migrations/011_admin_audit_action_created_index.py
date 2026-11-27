"""
Migration 011: composite index for the hot admin-audit action feed.

The cross-worker tuning audit feed reads the same ``admin_audit_log`` as the
``/audit`` endpoints with a fixed ``action`` and pages newest-first:

    SELECT ... FROM admin_audit_log a
    WHERE a.action = 'cross_worker_tuning_update'
    ORDER BY a.created_at DESC LIMIT ?

The schema only has single-column indexes on ``action`` and ``created_at``.
With those, the planner finds the matching rows through
``idx_admin_audit_action`` and then materialises a temporary B-tree to order
them (``USE TEMP B-TREE FOR ORDER BY``) on every request. A composite index
whose leading column is the equality filter and whose trailing column is the
sort key serves the whole query in one ordered scan (SQLite walks the index
backwards for the ``DESC`` ordering).

This definition mirrors the authoritative one in the admin schema so fresh
installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import logging

from src.core.security.hardening import require_identifier

logger = logging.getLogger(__name__)


# (index name, table name, ordered columns). All entries are static literals;
# the identifiers are validated through the same guard at import time (below)
# instead of being re-validated on every up()/down() call.
INDEXES = (
    (
        "idx_admin_audit_action_created",
        "admin_audit_log",
        ("action", "created_at"),
    ),
)


def _create_statement(name, table, columns):
    """Build a CREATE INDEX statement from a validated catalogue entry."""
    return (
        f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
        f"ON {require_identifier(table, 'table name')} "
        f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
    )


def _drop_statement(name):
    """Build a DROP INDEX statement from a validated catalogue entry."""
    return f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}"


# The catalogue is fixed. Derive the byte-identical DDL once at import rather
# than rebuilding the same strings (and re-running the identifier guard) on
# every call. No identifier is interpolated at an execute() site any more.
CREATE_STATEMENTS = tuple(_create_statement(*entry) for entry in INDEXES)
DROP_STATEMENTS = tuple(_drop_statement(name) for name, _table, _columns in INDEXES)


def up(db):
    """Create the composite admin-audit index (idempotent on both engines)."""
    for statement in CREATE_STATEMENTS:
        db.execute(statement)
    logger.info("Migration 011: created %d admin audit index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for statement in DROP_STATEMENTS:
        try:
            db.execute(statement)
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
