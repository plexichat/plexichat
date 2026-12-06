"""The unread badge aggregate must scale with live unreads, not row history.

``get_unread_totals`` sums ``notif_unread`` for one user on every
notification list poll. Rows are never deleted when their counters reach
zero: mark-read clamps them, so a long-lived account keeps one row per
conversation it has ever had an unread notification in. The plain
``user_id`` index therefore made the badge read proportional to that whole
history even though zero rows add nothing to either SUM.

The fix adds the ``> 0`` predicate (a no-op for the sums) and a partial
covering index over exactly the rows it can match, so the plan stays
proportional to the live unread set. These tests run EXPLAIN QUERY PLAN
against the real notification schema so a removed predicate or index fails
loudly, and they assert the aggregate values are unchanged.
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.notifications.manager.unread import UnreadMixin
from src.core.notifications.schema import SCHEMA

pytestmark = [pytest.mark.notifications, pytest.mark.unit]

_USER = 4242

# The pre-fix aggregate: same sums, no predicate, so no partial index.
_LEGACY_BADGE_SQL = (
    "SELECT COALESCE(SUM(unread_count), 0) as total, "
    "COALESCE(SUM(mention_count), 0) as mentions "
    "FROM notif_unread WHERE user_id = ?"
)


def _statements(schema: str) -> list[str]:
    statements = []
    for stmt in split_sql_statements(schema):
        body = "\n".join(
            line for line in stmt.splitlines() if not line.strip().startswith("--")
        ).strip()
        if body:
            statements.append(body)
    return statements


def _schema_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    for stmt in _statements(SCHEMA):
        conn.execute(stmt)
    return conn


def _plan(conn: sqlite3.Connection, sql: str, params: tuple) -> str:
    rows = conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    return " | ".join(row[3] for row in rows)


class _RecordingDB:
    """Minimal DB handle that records the SQL the manager issues."""

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self.queries: list[str] = []

    def fetch_one(self, sql, params=()):
        self.queries.append(" ".join(sql.split()))
        cursor = self._conn.execute(sql, params)
        row = cursor.fetchone()
        if row is None:
            return None
        return {column[0]: value for column, value in zip(cursor.description, row)}


class _Unread(UnreadMixin):
    def __init__(self, db):
        self._db = db


def _seed(conn: sqlite3.Connection, *, zero_rows: int, active_rows: int) -> None:
    """History rows that contribute nothing, then the live unread set."""
    rows = [
        (index + 1, _USER, index + 1, 0, 0, 1)
        for index in range(zero_rows)
    ]
    rows += [
        (zero_rows + index + 1, _USER, zero_rows + index + 1, 2, 1, 1)
        for index in range(active_rows)
    ]
    conn.executemany(
        "INSERT INTO notif_unread "
        "(id, user_id, conversation_id, unread_count, mention_count, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        rows,
    )


def test_schema_declares_partial_badge_index():
    assert "idx_notif_unread_user_nonzero" in SCHEMA


def test_badge_read_uses_partial_covering_index():
    conn = _schema_db()
    try:
        _seed(conn, zero_rows=5000, active_rows=4)
        db = _RecordingDB(conn)

        totals = _Unread(db).get_unread_totals(_USER)

        # Same sums as before: zero rows never contributed.
        assert (totals.unread_count, totals.mention_count) == (8, 4)
        sql = db.queries[-1]
        assert "unread_count > 0 OR mention_count > 0" in sql
        plan = _plan(conn, sql, (_USER,))
        assert "idx_notif_unread_user_nonzero" in plan, plan
    finally:
        conn.close()


def test_legacy_badge_query_would_scan_the_history_rows():
    """Non-vacuity: without the predicate the plan cannot use the index."""
    conn = _schema_db()
    try:
        plan = _plan(conn, _LEGACY_BADGE_SQL, (_USER,))
        assert "idx_notif_unread_user_nonzero" not in plan, plan
        assert "idx_notif_unread_user" in plan, plan
    finally:
        conn.close()


def test_zero_rows_only_badge_is_empty():
    conn = _schema_db()
    try:
        _seed(conn, zero_rows=500, active_rows=0)
        totals = _Unread(_RecordingDB(conn)).get_unread_totals(_USER)
        assert (totals.unread_count, totals.mention_count) == (0, 0)
    finally:
        conn.close()


def test_server_scoped_badge_stays_owner_and_server_scoped():
    conn = _schema_db()
    try:
        _seed(conn, zero_rows=10, active_rows=2)
        conn.execute(
            "UPDATE notif_unread SET server_id = 9 WHERE conversation_id IN (11, 12)"
        )
        # A foreign user's row with the same server id must never be summed.
        conn.execute(
            "INSERT INTO notif_unread "
            "(id, user_id, conversation_id, server_id, unread_count, mention_count, updated_at) "
            "VALUES (99001, 777, 88001, 9, 5, 5, 1)"
        )

        totals = _Unread(_RecordingDB(conn)).get_unread_totals(_USER, server_id=9)

        assert (totals.unread_count, totals.mention_count) == (4, 2)
    finally:
        conn.close()
