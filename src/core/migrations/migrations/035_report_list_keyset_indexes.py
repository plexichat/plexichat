"""
Migration 035: composite (reported_at, id) indexes for the report queues.

The moderator report lists (``get_message_reports`` / ``get_user_reports``)
order by ``reported_at DESC`` and page with ``LIMIT ? OFFSET ?``. The only
single-column index on ``reported_at`` does not offer the primary key as a
tiebreaker, so SQLite's planner fell back to a full table scan plus a temp
B-tree sort for the unfiltered queue: on a 20k-row table even the *first* page
cost ~581k VM operations. The keyset cursor added to the listing seeks with
``(reported_at, id) < (?, ?)``; the matching two-column index serves both the
order and the seek from one range (measured: ~1.3k VM ops for a shallow page,
~1.5k for a deep keyset page versus ~61k for the deep OFFSET page).

The definitions mirror the authoritative ones in the reports schema so fresh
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
        "idx_message_reports_reported_at_id",
        "message_reports",
        ("reported_at", "id"),
    ),
    (
        "idx_user_reports_reported_at_id",
        "user_reports",
        ("reported_at", "id"),
    ),
)


def up(db):
    """Create the composite report-queue indexes (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 035: created %d report-queue index(es)", len(INDEXES))


def down(db):
    """Drop only the indexes this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
