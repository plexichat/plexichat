"""
Migration 038: composite index for category-filtered server discovery.

The discovery directory browses one category ordered by popularity::

    SELECT l.*, s.name, s.icon_url
    FROM search_server_listings l
    LEFT JOIN srv_servers s ON l.server_id = s.id
    WHERE l.category = ? ORDER BY member_count DESC LIMIT ? OFFSET ?

``search_server_listings`` carries single-column indexes on ``category`` and
on ``member_count DESC``. The planner can seek the category rows with the
first one, but it then has to materialise a temporary B-tree to order them
(``USE TEMP B-TREE FOR ORDER BY``) on every category tab. A composite index
whose leading column is the equality filter and whose trailing column is the
sort key serves the filter and the order in one ordered scan (SQLite and
PostgreSQL both walk the index backwards for the ``DESC`` ordering).

This definition mirrors the authoritative one in the search schema so fresh
installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


# (index name, table name, ordered columns). All entries are static literals;
# the identifiers are still passed through require_identifier at the point of
# use so the DDL identifier guard audit does not need an allowlist exception.
INDEXES = (
    (
        "idx_search_listings_category_members",
        "search_server_listings",
        ("category", "member_count"),
    ),
)


def up(db):
    """Create the discovery category/member index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 038: created %d discovery index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
