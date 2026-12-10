"""Regression guards for inbound-request listing pagination.

``PlexiJoinManager.list_requests`` used to pay for the same ordered scan twice
on every page: the ``COUNT(*)`` wrapped the full
``SELECT ... ORDER BY requested_at DESC`` page query in a derived table. The
count is now a direct aggregate, and the listing gains an opt-in ``before``
keyset cursor on the indexed ``(requested_at, id)`` tuple so deep pages seek
instead of walking an OFFSET.

These tests pin:

* the count is one direct ``COUNT(*)`` on the table -- no ORDER BY, no derived
  table, no second execution of the page query;
* result parity -- a keyset page is exactly the OFFSET page, with the same
  response keys and the same deterministic ``requested_at DESC, id DESC``
  ordering;
* bounded cost -- the keyset branch is one statement with a tuple range seek
  and a bound ``LIMIT`` and no OFFSET walk, and SQLite's plan uses the shipped
  composite index without a temp b-tree sort;
* preserved filters and cursor validation before any DB access;
* the route forwards the cursor and turns a malformed one into a 400.

Run with: pytest -n 0 src/tests/plexijoin/test_inbound_list_keyset_parity.py
"""

from __future__ import annotations

import asyncio
import sqlite3

import pytest
from fastapi import HTTPException

from src.api.routes.admin import plexijoin as admin_route
from src.core.database.core.schema_splitter import split_sql_statements
from src.core.plexijoin.manager import PlexiJoinManager
from src.core.plexijoin.schema import SCHEMA
from src.core.security.hardening import HardeningViolation

pytestmark = pytest.mark.unit

N = 120
BASE = 1_700_000_000_000


class RecordingDB:
    """Real SQLite connection that records every statement and its params."""

    def __init__(self, conn):
        self.conn = conn
        self.calls = []

    def execute(self, sql, params=None):
        return self.conn.execute(sql, params or ())

    def fetch_one(self, sql, params=None):
        self.calls.append((sql, tuple(params or ())))
        cur = self.conn.execute(sql, params or ())
        cols = [d[0] for d in cur.description] if cur.description else []
        row = cur.fetchone()
        cur.close()
        return dict(zip(cols, row)) if row is not None else None

    def fetch_all(self, sql, params=None):
        self.calls.append((sql, tuple(params or ())))
        cur = self.conn.execute(sql, params or ())
        cols = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchall()
        cur.close()
        return [dict(zip(cols, r)) for r in rows]

    def plan(self, sql, params):
        """SQLite's query plan for ``sql``, joined into one uppercase string."""
        cur = self.conn.execute("EXPLAIN QUERY PLAN " + sql, params)
        rows = cur.fetchall()
        cur.close()
        return " ".join(str(row[3]) for row in rows).upper()


@pytest.fixture
def seeded_db():
    conn = sqlite3.connect(":memory:")
    # The real shipped schema, so the indexes exercised here are production's.
    for statement in split_sql_statements(SCHEMA):
        if statement:
            conn.execute(statement)
    rows = [
        (
            1000 + i,
            f"remote-{i}",
            f"https://remote{i}.example.com",
            "someone",
            "note",
            "active" if i % 2 else "pending",
            BASE + i,
            None,
            None,
        )
        for i in range(N)
    ]
    conn.executemany(
        "INSERT INTO plexijoin_inbound_requests (id, remote_instance_id, "
        "remote_url, requested_by, note, status, requested_at, reviewed_at, "
        "reviewed_by) VALUES (?,?,?,?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    return RecordingDB(conn)


def _cursor(row):
    return f"{row['requested_at']}:{row['id']}"


def _count_call(db):
    calls = [(sql, params) for sql, params in db.calls if "COUNT(*)" in sql]
    assert len(calls) == 1, calls
    return calls[0]


def test_count_is_direct_not_a_second_run_of_the_page_query(seeded_db):
    page = PlexiJoinManager(seeded_db).list_requests(per_page=10)

    count_sql, count_params = _count_call(seeded_db)
    assert count_sql == "SELECT COUNT(*) AS total FROM plexijoin_inbound_requests"
    assert "ORDER BY" not in count_sql.upper()
    assert " AS SUB" not in count_sql.upper()
    assert count_params == ()
    # Exactly one count plus one bounded page read: the page query is not
    # executed a second time to produce the total.
    assert len(seeded_db.calls) == 2
    assert page["total"] == N


def test_count_honours_filter_without_reordering(seeded_db):
    page = PlexiJoinManager(seeded_db).list_requests(status="active", per_page=5)

    count_sql, count_params = _count_call(seeded_db)
    assert count_sql == (
        "SELECT COUNT(*) AS total FROM plexijoin_inbound_requests WHERE status = ?"
    )
    assert count_params == ("active",)
    assert page["total"] == N // 2


def test_keyset_page_matches_offset_page_and_contract(seeded_db):
    mgr = PlexiJoinManager(seeded_db)
    prefix = mgr.list_requests(page=1, per_page=10)
    cursor = _cursor(prefix["requests"][-1])

    expected = mgr.list_requests(page=2, per_page=10)
    got = mgr.list_requests(page=2, per_page=10, before=cursor)

    assert got == expected
    assert list(got) == ["requests", "total", "page", "per_page", "pages"]
    assert got["total"] == N and got["page"] == 2 and got["per_page"] == 10
    sql, params = seeded_db.calls[-1]
    assert "(requested_at, id) < (?, ?)" in sql
    assert "ORDER BY requested_at DESC, id DESC" in sql
    assert "OFFSET" not in sql.upper()
    assert params == (BASE + N - 10, 1000 + N - 10, 10)


def test_keyset_preserves_status_filter(seeded_db):
    mgr = PlexiJoinManager(seeded_db)
    prefix = mgr.list_requests(status="active", page=1, per_page=7)
    cursor = _cursor(prefix["requests"][-1])

    expected = mgr.list_requests(status="active", page=2, per_page=7)
    got = mgr.list_requests(status="active", page=2, per_page=7, before=cursor)

    assert got == expected
    sql, params = seeded_db.calls[-1]
    assert "status = ?" in sql
    assert params[0] == "active"
    assert all(row["status"] == "active" for row in got["requests"])


def test_offset_path_unchanged(seeded_db):
    """Old callers keep the exact statement shape."""
    page = PlexiJoinManager(seeded_db).list_requests(page=2, per_page=10)

    sql, params = seeded_db.calls[-1]
    assert "LIMIT ? OFFSET ?" in sql
    assert "(requested_at, id) <" not in sql
    assert params == (10, 10)
    assert page["page"] == 2 and page["per_page"] == 10


def test_keyset_page_plan_seeks_without_sort(seeded_db):
    PlexiJoinManager(seeded_db).list_requests(
        per_page=10, before=f"{BASE + 100}:{1100}"
    )

    sql, params = seeded_db.calls[-1]
    plan = seeded_db.plan(sql, params)
    # SQLite's (requested_at) index already carries the rowid, so the tuple
    # seek is served by it; on PostgreSQL the shipped (requested_at, id)
    # composite serves the same predicate.
    assert "USING INDEX IDX_PLEXIJOIN_INBOUND_REQUESTED" in plan
    assert "TEMP B-TREE" not in plan


def test_status_filtered_count_and_keyset_use_status_composite(seeded_db):
    mgr = PlexiJoinManager(seeded_db)

    mgr.list_requests(status="active", per_page=5)
    count_sql, count_params = _count_call(seeded_db)
    count_plan = seeded_db.plan(count_sql, count_params)
    assert "IDX_PLEXIJOIN_INBOUND_STATUS_REQUESTED_ID" in count_plan
    assert "TEMP B-TREE" not in count_plan

    mgr.list_requests(status="active", per_page=5, before=f"{BASE + 100}:{1100}")
    sql, params = seeded_db.calls[-1]
    page_plan = seeded_db.plan(sql, params)
    assert "IDX_PLEXIJOIN_INBOUND_STATUS_REQUESTED_ID" in page_plan
    assert "TEMP B-TREE" not in page_plan


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "abc",
        "1",
        "1:",
        ":2",
        "1:2:3",
        "-1:5",
        "١:٥",
        "1_0:2",
        "9223372036854775808:1",
        "1:" + "9" * 5000,
        42,
        True,
    ],
)
def test_invalid_cursor_rejected_before_db(seeded_db, bad):
    before = list(seeded_db.calls)
    with pytest.raises(HardeningViolation):
        PlexiJoinManager(seeded_db).list_requests(before=bad)
    assert seeded_db.calls == before


class _Req:
    client = None
    headers = {}


def _patch_route(monkeypatch, manager):
    monkeypatch.setattr(admin_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        admin_route, "require_admin_permission", lambda request, perm: 1
    )
    monkeypatch.setattr(
        admin_route, "_get_plexijoin_manager", lambda request, **kwargs: manager
    )


def test_route_forwards_cursor(monkeypatch):
    seen = {}

    class _Mgr:
        def list_requests(self, **kwargs):
            seen.update(kwargs)
            return {"requests": [], "total": 0, "page": 1, "per_page": 50, "pages": 0}

    _patch_route(monkeypatch, _Mgr())

    asyncio.run(
        admin_route.list_requests(
            _Req(), status=None, page=1, per_page=50, before="123:456"
        )
    )

    assert seen == {"status": None, "page": 1, "per_page": 50, "before": "123:456"}


def test_route_maps_bad_cursor_to_400(monkeypatch):
    class _Mgr:
        def list_requests(self, **kwargs):
            raise HardeningViolation("invalid request cursor")

    _patch_route(monkeypatch, _Mgr())

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            admin_route.list_requests(
                _Req(), status=None, page=1, per_page=50, before="not-a-cursor"
            )
        )
    assert exc.value.status_code == 400
