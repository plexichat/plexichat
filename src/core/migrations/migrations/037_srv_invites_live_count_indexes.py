"""
Migration 037: covering indexes for the live-invite counts.

Migration 036 indexed the invite *list* ((server_id, revoked, created_at) in
newest-first order). Every invite mint still runs two live-count queries --
in ``_enforce_invite_quota``/``_raise_active_invite_limit`` and again as the
guard subqueries of the atomic INSERT in ``create_invite``::

    SELECT COUNT(*) AS c FROM srv_invites
    WHERE inviter_id = ? AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?)
    SELECT COUNT(*) AS c FROM srv_invites
    WHERE server_id = ? AND revoked = 0 AND (expires_at IS NULL OR expires_at > ?)

The inviter count had no usable index at all (full table scan per mint,
growing without bound because expired-but-unrevoked rows are never reaped),
and the server count could only use the (server_id, revoked) prefix of the
036 index, fetching the table row for every candidate to test expires_at.
Composite indexes ending in expires_at make both predicates index-only:
the planner seeks the (scope, revoked) range and tests expiry from the
index entry alone. Definitions mirror the authoritative servers schema so
fresh installs and migrated databases converge; CREATE INDEX IF NOT EXISTS
keeps the migration idempotent on SQLite and PostgreSQL.
"""

import utils.logger as logger

from src.core.security.hardening import require_identifier


# (index name, table name, ordered columns). All entries are static literals;
# the identifiers are still passed through require_identifier at the point of
# use so the DDL identifier guard audit does not need an allowlist exception.
INDEXES = (
    (
        "idx_srv_invites_inviter_revoked_expires",
        "srv_invites",
        ("inviter_id", "revoked", "expires_at"),
    ),
    (
        "idx_srv_invites_server_revoked_expires",
        "srv_invites",
        ("server_id", "revoked", "expires_at"),
    ),
)


def up(db):
    """Create the srv_invites live-count indexes (idempotent)."""
    for name, table, columns in INDEXES:
        db.execute(
            f"CREATE INDEX IF NOT EXISTS {require_identifier(name, 'index name')} "
            f"ON {require_identifier(table, 'table name')} "
            f"({', '.join(require_identifier(col, 'column name') for col in columns)})"
        )
    logger.info("Migration 037: created %d invite-count index(es)", len(INDEXES))


def down(db):
    """Drop only the indexes this migration created."""
    for name, _table, _columns in INDEXES:
        try:
            db.execute(f"DROP INDEX IF EXISTS {require_identifier(name, 'index name')}")
        except Exception:  # pragma: no cover - defensive, index may be gone
            pass
