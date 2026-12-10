"""Benchmark + parity: deep-page cost of the moderator report listings.

``get_message_reports`` / ``get_user_reports`` paged with ``ORDER BY
reported_at DESC LIMIT ? OFFSET ?``. SQLite walks the ordered index from the
start and discards every row before ``OFFSET``, so a deep page costs O(offset)
while a shallow page costs O(page size).

The benchmark counts SQLite virtual-machine operations for the page query via
``Connection.set_progress_handler`` -- a deterministic proxy for rows scanned
that does not flake under load. It creates the production reports schema and
exercises the real page helper.

The keyset tests call ``_query_report_page`` with the new ``before`` cursor.
On the unfixed tree that argument does not exist, so they fail (TypeError);
after the fix they must pass with flat cost and page parity.
Run with: pytest -n 0 src/tests/reports/test_report_list_keyset_benchmark.py
"""

from __future__ import annotations

import asyncio
import sqlite3
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

from src.api.routes.admin import moderation
from src.core import reports
from src.core.security.hardening import HardeningViolation

pytestmark = pytest.mark.unit

N = 20_000
LIMIT = 50
DEEP_PAGE = N // LIMIT
DEEP_OFFSET = (DEEP_PAGE - 1) * LIMIT
BASE_TS = 1_700_000_000_000

_MESSAGE_COLUMNS = (
    "id, message_id, channel_id, reporter_id, reported_user_id, reason, "
    "category, status, reported_at"
)
_USER_COLUMNS = (
    "id, reported_user_id, reporter_id, reason, category, status, reported_at"
)


class VMCounterDB:
    """Minimal DB adapter counting VM ops executed by each ``fetch_all``."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.last_ops = 0
        self.last_sql = ""
        self.last_params = ()

    def execute(self, sql, params=None):
        return self.conn.execute(sql, params or ())

    def fetch_all(self, sql, params=None):
        counter = {"ops": 0}

        def _progress() -> int:
            counter["ops"] += 1
            return 0

        self.conn.set_progress_handler(_progress, 1)
        try:
            cur = self.conn.execute(sql, params or ())
            cols = [d[0] for d in cur.description] if cur.description else []
            rows = cur.fetchall()
            cur.close()
            self.last_ops = counter["ops"]
            self.last_sql = " ".join(sql.split())
            self.last_params = tuple(params or ())
            return [dict(zip(cols, r)) for r in rows]
        finally:
            self.conn.set_progress_handler(None, 0)


@pytest.fixture
def seeded_db():
    conn = sqlite3.connect(":memory:")
    db = VMCounterDB(conn)
    # The real production schema (tables + indexes), through the module API.
    reports.create_tables(db)
    message_rows = [
        (
            10**15 + i,
            100 + i,
            200 + i,
            7,
            8,
            "spam",
            "spam",
            "pending" if i % 3 else "reviewed",
            BASE_TS + i,
        )
        for i in range(N)
    ]
    conn.executemany(
        f"INSERT INTO message_reports ({_MESSAGE_COLUMNS}) VALUES (?,?,?,?,?,?,?,?,?)",
        message_rows,
    )
    conn.executemany(
        f"INSERT INTO user_reports ({_USER_COLUMNS}) VALUES (?,?,?,?,?,?,?)",
        [
            (
                10**15 + i,
                100_000 + i,  # distinct targets: a pending pair is unique
                7,
                "abuse",
                "harassment",
                "pending" if i % 2 else "reviewed",
                BASE_TS + i,
            )
            for i in range(N)
        ],
    )
    conn.commit()
    try:
        yield db
    finally:
        conn.close()


def _cursor_at_offset(db, table="message_reports", offset=DEEP_OFFSET, status=None):
    """Keyset cursor of the row just before a given OFFSET page."""
    where = " WHERE status = ?" if status else ""
    params = ([status] if status else []) + [offset - 1]
    row = db.conn.execute(
        f"SELECT reported_at, id FROM {table}{where} "
        "ORDER BY reported_at DESC LIMIT 1 OFFSET ?",
        params,
    ).fetchone()
    return f"{row[0]}:{row[1]}"


def _ids(rows):
    return [int(row["id"]) for row in rows]


def test_offset_deep_page_scans_far_more_than_shallow(seeded_db):
    """BEFORE the fix: OFFSET makes a deep page walk the whole index.

    Still holds on the fixed tree -- callers that omit the cursor keep the
    legacy OFFSET path, so this documents *why* the keyset path exists.
    """
    reports._query_report_page(seeded_db, "message_reports", None, LIMIT, 0, None)
    shallow = seeded_db.last_ops
    reports._query_report_page(
        seeded_db, "message_reports", None, LIMIT, DEEP_OFFSET, None
    )
    deep = seeded_db.last_ops
    print(
        f"\nOFFSET page-query VM ops: shallow={shallow} deep={deep} "
        f"ratio={deep / max(shallow, 1):.1f}x N={N} limit={LIMIT}"
    )
    assert deep > shallow * 10, (shallow, deep)


def test_keyset_deep_page_cost_is_flat(seeded_db):
    """AFTER the fix: seeking by (reported_at, id) makes depth irrelevant."""
    reports._query_report_page(seeded_db, "message_reports", None, LIMIT, 0, None)
    shallow = seeded_db.last_ops
    cursor = _cursor_at_offset(seeded_db)
    reports._query_report_page(seeded_db, "message_reports", None, LIMIT, 0, cursor)
    deep = seeded_db.last_ops
    print(
        f"\nKEYSET page-query VM ops: shallow={shallow} deep={deep} "
        f"ratio={deep / max(shallow, 1):.2f}x N={N} limit={LIMIT}"
    )
    assert "OFFSET" not in seeded_db.last_sql.upper()
    assert "(reported_at, id) < (?, ?)" in seeded_db.last_sql
    assert deep <= shallow * 3, (shallow, deep)


def test_keyset_page_matches_offset_page(seeded_db):
    """AFTER the fix: the keyset page is the old OFFSET page, row for row."""
    for table in ("message_reports", "user_reports"):
        offset_rows = reports._query_report_page(
            seeded_db, table, None, LIMIT, DEEP_OFFSET, None
        )
        cursor = _cursor_at_offset(seeded_db, table)
        key_rows = reports._query_report_page(seeded_db, table, None, LIMIT, 0, cursor)
        assert _ids(key_rows) == _ids(offset_rows), table


def test_keyset_with_status_filter_matches_offset_and_stays_flat(seeded_db):
    """The filtered queue keeps its index and its exact page under the seek."""
    status = "pending"
    offset = 13_000  # deep inside the ~13.3k pending rows
    offset_rows = reports._query_report_page(
        seeded_db, "message_reports", status, LIMIT, offset, None
    )
    offset_ops = seeded_db.last_ops
    cursor = _cursor_at_offset(seeded_db, offset=offset, status=status)
    key_rows = reports._query_report_page(
        seeded_db, "message_reports", status, LIMIT, 0, cursor
    )
    key_ops = seeded_db.last_ops
    assert _ids(key_rows) == _ids(offset_rows)
    assert "status = ?" in seeded_db.last_sql
    assert key_ops < offset_ops, (offset_ops, key_ops)


def test_public_listing_accepts_cursor(seeded_db, monkeypatch):
    """The public API wires the cursor into the same page helper."""
    monkeypatch.setattr(reports, "_db", seeded_db)
    monkeypatch.setattr(reports, "_setup_complete", True)
    offset_rows = reports.get_message_reports(limit=LIMIT, offset=DEEP_OFFSET)
    cursor = _cursor_at_offset(seeded_db)
    key_rows = reports.get_message_reports(limit=LIMIT, before=cursor)
    assert [r.id for r in key_rows] == [r.id for r in offset_rows]


def test_cursor_cannot_be_combined_with_offset(seeded_db):
    with pytest.raises(HardeningViolation):
        reports._query_report_page(
            seeded_db, "message_reports", None, LIMIT, 1, "1700000000000:1"
        )


@pytest.mark.parametrize(
    "cursor",
    [
        "",
        "not-a-cursor",
        "1:2:3",
        ":2",
        "1:",
        "abc:1",
        "1:abc",
        "1:0",  # ids are snowflakes, never zero
        "-1:1",
        "1" * 50 + ":1",  # oversized cursor is rejected before SQL
        True,
    ],
)
def test_malformed_cursor_is_rejected_before_sql(seeded_db, cursor):
    calls = []
    original = seeded_db.fetch_all
    seeded_db.fetch_all = lambda sql, params=None: (
        calls.append(sql) or original(sql, params)
    )
    try:
        with pytest.raises(HardeningViolation):
            reports._query_report_page(
                seeded_db, "message_reports", None, LIMIT, 0, cursor
            )
    finally:
        seeded_db.fetch_all = original
    assert calls == []


def _request() -> Request:
    return cast(Request, SimpleNamespace())


def _fake_reports_module(calls, error=None):
    class _Reports:
        def get_message_reports(self, status_filter, limit, offset, before=None):
            calls.append((status_filter, limit, offset, before))
            if error is not None:
                raise error
            return []

        def get_user_reports(self, status_filter, limit, offset, before=None):
            calls.append((status_filter, limit, offset, before))
            if error is not None:
                raise error
            return []

    return _Reports()


def test_routes_forward_cursor(monkeypatch):
    calls = []
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(
        moderation, "_get_reports_module", lambda: _fake_reports_module(calls)
    )
    req = _request()
    asyncio.run(moderation.get_message_reports(req, None, 50, 0, "1700000000000:42"))
    asyncio.run(moderation.get_user_reports(req, "pending", 25, 0, "1700000000001:43"))
    assert calls == [
        (None, 50, 0, "1700000000000:42"),
        ("pending", 25, 0, "1700000000001:43"),
    ]


def test_routes_keep_legacy_call_shape_without_cursor(monkeypatch):
    calls = []
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(
        moderation, "_get_reports_module", lambda: _fake_reports_module(calls)
    )
    req = _request()
    asyncio.run(moderation.get_message_reports(req, None, 50, 0))
    # No cursor => the pre-existing positional call, so older callers/tests
    # whose fake lacks the keyword keep working unchanged.
    assert calls == [(None, 50, 0, None)]


@pytest.mark.parametrize(
    "handler", [moderation.get_message_reports, moderation.get_user_reports]
)
def test_route_maps_bad_cursor_to_400(monkeypatch, handler):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(
        moderation,
        "_get_reports_module",
        lambda: _fake_reports_module([], error=HardeningViolation("bad cursor")),
    )
    with pytest.raises(HTTPException) as excinfo:
        asyncio.run(handler(_request(), None, 50, 0, "bogus"))
    assert excinfo.value.status_code == 400
