"""
Migration 022: composite target/created_at index for admin audit-log searches.

The admin audit-log list and export endpoints filter by ``target_type`` and
page newest-first::

    SELECT * FROM admin_audit_log WHERE target_type = ?
    ORDER BY created_at DESC LIMIT ?

The schema's only target index is ``(target_type, target_id)``. It finds the
matching rows but trails with the wrong column, so the planner materialises a
temporary B-tree (``USE TEMP B-TREE FOR ORDER BY``) on every page. A composite
whose leading column is the equality filter and whose trailing column is the
sort key serves the page in one ordered index scan. Rows and their order are
unchanged; only the access path differs.

This definition mirrors the authoritative one in the admin schema so fresh
installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import logging

from src.core.security.hardening import require_identifier

logger = logging.getLogger(__name__)


# (index name, table name, ordered columns). All entries are static literals;
# identifiers still pass through require_identifier at the point of use.
INDEXES = (
    (
        "idx_admin_audit_target_created",
        "admin_audit_log",
        ("target_type", "created_at"),
    ),
)


def up(db):
    """Create the composite target audit index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 022: created %d admin audit index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
