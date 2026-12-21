"""Query-plan guards for the user-directory fallback's leading-wildcard LIKE.

The fallback matches partial usernames with ``LOWER(username) LIKE '%q%'``.
A leading wildcard cannot use an index, so the page bound only helps if the
ordered scan drives the plan: SQLite walks UNIQUE(username) in ``ORDER BY``
order, applies the LIKE per row and stops at ``LIMIT``/``OFFSET``.

``deletion_status = 'active'`` used to defeat that: the planner drove from
``idx_auth_users_deletion_status`` and materialised a temporary B-tree over
every active row, so the LIMIT never bounded the sort. ``_DIRECTORY_FALLBACK_SQL``
keeps the soft-delete predicate exact but non-sargable
(``COALESCE(deletion_status, 'active') = 'active'``), which keeps the ordered
unique-username index as the driver. These tests pin the plan before/after and
result parity; they are non-vacuous because the baseline still sorts.
"""

from __future__ import annotations

import random
import sqlite3
import string

import pytest

from src.core.search.manager.user_search import (
    _DIRECTORY_FALLBACK_SQL,
    UserSearchMixin,
)

pytestmark = [pytest.mark.unit, pytest.mark.search]

# The pre-fix statement, kept verbatim so the baseline plan is a must-fail
# check rather than a hand-written approximation.
_LEGACY_FALLBACK_SQL = (
    "SELECT id, username FROM auth_users "
    "WHERE deletion_status = 'active' AND LOWER(username) LIKE ? ESCAPE '\\' "
    "ORDER BY username LIMIT ? OFFSET ?"
)

_AUTH_USERS_DDL = """
CREATE TABLE auth_users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    email_index TEXT UNIQUE,
    deletion_status TEXT NOT NULL DEFAULT 'active'
);
CREATE INDEX idx_auth_users_email_index ON auth_users(email_index);
CREATE INDEX idx_auth_users_deletion_status ON auth_users(deletion_status);
CREATE UNIQUE INDEX idx_auth_users_username_lower ON auth_users(LOWER(username));
"""


def _seeded_db(analyze: bool, count: int = 5000) -> sqlite3.Connection:
    """In-memory auth_users shaped like the real schema, deterministically seeded.

    A realistically populated table matters: on a handful of rows the planner
    legitimately scans instead of seeking and the plan assertions would be
    noise. About a tenth of the rows are soft-deleted so the deletion-status
    index stays an attractive (wrong) driver.
    """
    conn = sqlite3.connect(":memory:")
    conn.executescript(_AUTH_USERS_DDL)
    rng = random.Random(42)
    rows = []
    for i in range(count):
        name = "".join(rng.choice(string.ascii_lowercase) for _ in range(8)) + f"_{i}"
        status = "deleted" if i % 10 == 0 else "active"
        rows.append((i + 1, name, f"{i:064x}", status))
    conn.executemany(
        "INSERT INTO auth_users (id, username, email_index, deletion_status) "
        "VALUES (?, ?, ?, ?)",
        rows,
    )
    if analyze:
        conn.execute("ANALYZE")
    conn.commit()
    return conn


def _plan(conn: sqlite3.Connection, sql: str, params: tuple) -> str:
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params)
    )


@pytest.mark.parametrize("analyze", [True, False])
def test_fallback_plan_is_ordered_scan_without_sort(analyze):
    conn = _seeded_db(analyze)
    try:
        plan = _plan(conn, _DIRECTORY_FALLBACK_SQL, ("%a%", 25, 0))

        assert "TEMP B-TREE" not in plan, f"fallback still sorts:\n{plan}"
        assert "idx_auth_users_deletion_status" not in plan, (
            f"fallback is still driven by the deletion-status index:\n{plan}"
        )
        assert "USING INDEX" in plan, f"fallback is not using an index:\n{plan}"
    finally:
        conn.close()


@pytest.mark.parametrize("analyze", [True, False])
def test_legacy_fallback_plan_sorts_before_the_limit(analyze):
    """Must-fail-before: the old predicate pre-filters, then sorts everything."""
    conn = _seeded_db(analyze)
    try:
        plan = _plan(conn, _LEGACY_FALLBACK_SQL, ("%a%", 25, 0))

        assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
    finally:
        conn.close()


@pytest.mark.parametrize("offset", [0, 5, 100])
@pytest.mark.parametrize("pattern", ["%a%", "%zzz%", "%q_1%", "%\\%%"])
def test_fallback_rows_are_unchanged(pattern, offset):
    """The rewrite must be plan-only: same rows, same order, same paging."""
    conn = _seeded_db(analyze=True)
    try:
        params = (pattern, 25, offset)
        legacy = [tuple(r) for r in conn.execute(_LEGACY_FALLBACK_SQL, params)]
        current = [tuple(r) for r in conn.execute(_DIRECTORY_FALLBACK_SQL, params)]

        assert current == legacy
        if pattern == "%a%" and offset == 0:
            assert current, "parity check needs at least one matching row"
    finally:
        conn.close()


class _RecordingDB:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def fetch_all(self, sql, params=None):
        self.calls.append((sql, params))
        return self.rows


class _FallbackHost(UserSearchMixin):
    def __init__(self, rows):
        self._db = _RecordingDB(rows)


def test_fallback_issues_the_pinned_statement_with_escaped_pattern():
    host = _FallbackHost([{"id": 7, "username": "50%_off"}])

    results = host._supplemental_user_results("50%_off", set(), limit=10, offset=3)

    assert [r.user_id for r in results] == [7]
    sql, params = host._db.calls[0]
    assert sql == _DIRECTORY_FALLBACK_SQL
    # LIKE metacharacters stay literal, and the offset reaches the page.
    assert params == ("%50\\%\\_off%", 10, 3)


def test_scoped_fallback_keeps_its_bounded_pool():
    host = _FallbackHost([])

    host._supplemental_user_results(
        "alice", set(), limit=10, allowed_user_ids={1, 2, 3}
    )

    _sql, params = host._db.calls[0]
    # max(10 * 8, 50) is the bounded over-fetch for a scoped search.
    assert params[1] == 80
