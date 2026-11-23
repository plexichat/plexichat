"""
Migration 015: composite index for the hot per-user session lookup paths.

Session verification, the session list, bulk session hydration and the
per-user session cap all read live sessions through a ``user_id`` filter with
a ``revoked`` predicate, for example::

    SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked = 0
    SELECT * FROM auth_sessions WHERE user_id = ? AND revoked = 0
    SELECT * FROM auth_sessions WHERE user_id IN (...) AND revoked = 0

``auth_sessions`` only has indexes on ``token_hash`` and ``ip_index``, so none
of these lookups has an access path matching its filter: every login, session
listing and bulk hydration full-scans the whole sessions table
(``SCAN auth_sessions``). A composite index whose leading column is the
equality filter and whose trailing column is the revoked predicate serves the
count as a covering index and turns the others into a narrow seek.

This definition mirrors the authoritative one in the auth schema so fresh
installs and already-migrated databases converge on the same shape.
``CREATE INDEX IF NOT EXISTS`` keeps the migration idempotent on SQLite and
PostgreSQL.
"""

import logging

from src.core.security.hardening import require_identifier

logger = logging.getLogger(__name__)


# (index name, table name, ordered columns). All entries are static literals;
# the identifiers are still passed through require_identifier at the point of
# use so the DDL identifier guard audit does not need an allowlist exception.
INDEXES = (
    (
        "idx_auth_sessions_user_revoked",
        "auth_sessions",
        ("user_id", "revoked"),
    ),
)


def up(db):
    """Create the composite session lookup index (idempotent on both engines)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 015: created %d session lookup index(es)", len(INDEXES))


def down(db):
    """Drop only the index this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
