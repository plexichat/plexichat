"""Parity and edge coverage for the report-queue keyset cursor.

Migration 035 added ``(reported_at, id)`` indexes and the legacy moderator
listings (``get_message_reports`` / ``get_user_reports``) grew an optional
``before`` cursor of the form ``"reported_at:id"``. The cursor replaces the
``LIMIT ? OFFSET ?`` walk with a ``(reported_at, id) < (?, ?)`` seek.

The benchmark module proves a deep keyset page is cheap and equals one OFFSET
page. This module pins the behaviour at the edges instead:

* ties -- many reports share one millisecond, so ``id DESC`` is the only
  stable tiebreaker; a page boundary inside a tie group must not drop or
  repeat a row,
* empty pages -- a cursor at or below the oldest row, an empty queue, a
  filter with no matches, a zero limit,
* invalid cursors -- malformed, homoglyph, negative, out-of-range, oversized
  and non-string values are rejected before any SQL runs,
* filters -- ``status`` plus cursor keeps the OFFSET order, and the cursor is
  a position rather than a membership predicate.

Every valid-cursor case is compared against the legacy OFFSET listing on the
real migrated schema, so the two addressing styles cannot drift apart.
"""

from __future__ import annotations

import pytest

from src.core import reports
from src.core.security.hardening import HardeningViolation

pytestmark = pytest.mark.unit

BASE_TS = 1_700_000_000_000
TABLES = ("message_reports", "user_reports")

# (id, reported_at offset, status). Ids deliberately disagree with the
# timestamp order and several rows share one millisecond, so an ORDER BY that
# forgot the id tiebreaker would return ties in rowid (insertion) order.
SEEDS = {
    "message_reports": (
        (101, 40, "pending"),
        (102, 30, "reviewed"),
        (103, 30, "pending"),
        (104, 30, "pending"),
        (105, 20, "reviewed"),
        (106, 20, "pending"),
        (107, 10, "pending"),
        (108, 10, "pending"),
        (109, 10, "reviewed"),
        (110, 10, "pending"),
    ),
    "user_reports": (
        (201, 50, "pending"),
        (202, 40, "pending"),
        (203, 40, "reviewed"),
        (204, 40, "pending"),
        (205, 30, "reviewed"),
        (206, 30, "pending"),
        (207, 20, "pending"),
        (208, 20, "pending"),
        (209, 10, "reviewed"),
        (210, 10, "pending"),
    ),
}


class _RecordingDB:
    """Tiny db adapter: records any SQL that reaches it, returns no rows."""

    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=None):
        self.calls.append((" ".join(sql.split()), tuple(params or ())))
        return []


def _insert(db, table, report_id, reported_at, status):
    if table == "message_reports":
        db.execute(
            "INSERT INTO message_reports "
            "(id, message_id, channel_id, reporter_id, reported_user_id, "
            " reason, category, status, reported_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                report_id,
                10_000 + report_id,
                20_000 + report_id,
                7,
                8,
                "spam",
                "spam",
                status,
                reported_at,
            ),
        )
    else:
        db.execute(
            "INSERT INTO user_reports "
            "(id, reported_user_id, reporter_id, reason, category, status, "
            " reported_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                report_id,
                30_000 + report_id,
                7,
                "abuse",
                "harassment",
                status,
                reported_at,
            ),
        )


@pytest.fixture
def reports_module(db):
    """The reports module bound to the migrated test database."""
    reports.setup(db)
    return reports


@pytest.fixture
def queue(reports_module, db):
    """A reports module whose two legacy queues hold the deterministic seed."""
    for table, rows in SEEDS.items():
        for report_id, offset, status in rows:
            _insert(db, table, report_id, BASE_TS + offset, status)
    return reports_module


def _list(table, **kwargs):
    getter = (
        reports.get_message_reports
        if table == "message_reports"
        else reports.get_user_reports
    )
    return getter(**kwargs)


def _expected_ids(table, status=None):
    """The seeded rows in the queue's documented order."""
    rows = [row for row in SEEDS[table] if status is None or row[2] == status]
    ordered = sorted(rows, key=lambda row: (-(BASE_TS + row[1]), -row[0]))
    return [row[0] for row in ordered]


def _walk(table, limit, status=None):
    """Page with the cursor to exhaustion; return (flat ids, page id lists)."""
    pages = []
    before = None
    for _ in range(1000):
        page = _list(table, status_filter=status, limit=limit, before=before)
        if not page:
            return [report_id for ids in pages for report_id in ids], pages
        pages.append([row.id for row in page])
        last = page[-1]
        before = f"{last.reported_at}:{last.id}"
    raise AssertionError("cursor walk did not terminate")


# ---------------------------------------------------------------------------
# Stable ordering on ties
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("table", TABLES)
@pytest.mark.parametrize("status", [None, "pending", "reviewed"])
@pytest.mark.parametrize("limit", [1, 3, 7])
def test_cursor_walk_matches_offset_listing_page_for_page(queue, table, status, limit):
    ids, pages = _walk(table, limit, status)
    expected = _expected_ids(table, status)

    assert ids == expected
    assert len(ids) == len(set(ids)), "a cursor page repeated a row"

    flat = []
    for page in pages:
        assert page == expected[len(flat) : len(flat) + limit]
        flat.extend(page)


@pytest.mark.parametrize("table", TABLES)
def test_order_is_strictly_descending_by_reported_at_then_id(queue, table):
    rows = _list(table, limit=reports.MAX_PAGE_SIZE)
    keys = [(row.reported_at, row.id) for row in rows]
    assert keys == sorted(keys, reverse=True)
    assert len(keys) == len(SEEDS[table])


@pytest.mark.parametrize("table", TABLES)
def test_tie_group_is_id_descending_across_a_page_boundary(queue, table):
    # limit=2 splits the three-row tie at BASE_TS + 30 (message queue) and
    # the two-row tie at BASE_TS + 20, so the group is read over two pages.
    ids, _pages = _walk(table, 2)
    by_id = {row.id: row for row in _list(table, limit=reports.MAX_PAGE_SIZE)}
    tie_ids = [
        report_id for report_id in ids if by_id[report_id].reported_at == BASE_TS + 30
    ]

    assert tie_ids == sorted(tie_ids, reverse=True)
    assert len(tie_ids) == sum(
        1 for _id, offset, _status in SEEDS[table] if offset == 30
    )


@pytest.mark.parametrize("table", TABLES)
def test_cursor_row_is_excluded_from_the_next_page(queue, table):
    first = _list(table, limit=1)
    cursor_row = first[0]
    next_page = _list(
        table,
        limit=reports.MAX_PAGE_SIZE,
        before=f"{cursor_row.reported_at}:{cursor_row.id}",
    )

    assert cursor_row.id not in [row.id for row in next_page]
    assert [row.id for row in next_page] == _expected_ids(table)[1:]


# ---------------------------------------------------------------------------
# Empty pages
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("table", TABLES)
def test_cursor_at_the_oldest_row_returns_empty(queue, table):
    oldest = _list(table, limit=reports.MAX_PAGE_SIZE)[-1]

    assert _list(table, limit=10, before=f"{oldest.reported_at}:{oldest.id}") == []


@pytest.mark.parametrize("table", TABLES)
def test_cursor_below_the_oldest_row_returns_empty(queue, table):
    assert _list(table, limit=10, before=f"{BASE_TS}:1") == []


@pytest.mark.parametrize("table", TABLES)
def test_cursor_on_an_empty_queue_returns_empty(reports_module, table):
    assert _list(table, limit=10, before="123:456") == []


@pytest.mark.parametrize("table", TABLES)
def test_filter_with_no_matches_and_a_cursor_returns_empty(queue, table):
    assert (
        _list(
            table,
            status_filter="dismissed",
            limit=10,
            before=f"{BASE_TS + 25}:999",
        )
        == []
    )


@pytest.mark.parametrize("table", TABLES)
@pytest.mark.parametrize("limit", [0, -1])
def test_non_positive_limit_with_a_cursor_returns_empty(queue, table, limit):
    assert _list(table, limit=limit, before=f"{BASE_TS + 25}:999") == []


@pytest.mark.parametrize("table", TABLES)
def test_cursor_newer_than_every_row_returns_the_first_page(queue, table):
    # A cursor is an upper bound, not an exact position: when no row matches
    # it the listing still starts from the newest row.
    page = _list(table, limit=3, before=f"{BASE_TS + 999}:999")

    assert [row.id for row in page] == _expected_ids(table)[:3]


@pytest.mark.parametrize("table", TABLES)
def test_offset_zero_is_allowed_with_a_cursor(queue, table):
    cursor = f"{BASE_TS + 25}:999"

    assert _list(table, offset=0, before=cursor) == _list(table, before=cursor)


@pytest.mark.parametrize("table", TABLES)
def test_negative_offset_is_clamped_with_a_cursor(queue, table):
    # offset is clamped before the cursor check, so -1 behaves like 0.
    cursor = f"{BASE_TS + 25}:999"

    assert _list(table, offset=-1, before=cursor) == _list(table, before=cursor)


@pytest.mark.parametrize("table", TABLES)
def test_cursor_with_a_positive_offset_is_rejected(queue, table):
    with pytest.raises(HardeningViolation):
        _list(table, offset=1, before=f"{BASE_TS + 25}:999")


@pytest.mark.parametrize("table", TABLES)
def test_limit_is_capped_with_a_cursor(queue, table):
    page = _list(table, limit=10**6, before=f"{BASE_TS + 999}:999")

    assert len(page) == len(SEEDS[table])


# ---------------------------------------------------------------------------
# Invalid cursors
# ---------------------------------------------------------------------------

INVALID_CURSORS = [
    "",
    ":",
    "1:2:3",
    ":2",
    "1:",
    "abc:1",
    "1:abc",
    "1:0",  # ids are snowflakes, never zero
    "0:0",
    "-1:1",
    "1:-1",
    "1.5:2",
    "1:2.5",
    "1e3:2",
    "0x10:1",
    "1_0:2",
    "\u0661:\u0662",  # Arabic-Indic digits
    "\uff11:\uff12",  # fullwidth digits
    "+:1",
    "1:+",
    f"{2**63}:1",  # reported_at over the signed 64-bit max
    f"1:{2**63}",  # id over the signed 64-bit max
    "9" * 42 + ":1",  # longer than the 41-char cap
    True,
    1,
    1.5,
    b"1:2",
    ["1:2"],
]


@pytest.mark.parametrize("table", TABLES)
@pytest.mark.parametrize("cursor", INVALID_CURSORS, ids=repr)
def test_invalid_cursor_is_rejected_before_any_sql(table, cursor):
    db = _RecordingDB()

    with pytest.raises(HardeningViolation):
        reports._query_report_page(db, table, None, 10, 0, cursor)

    assert db.calls == []


@pytest.mark.parametrize("table", TABLES)
def test_cursor_boundaries_are_accepted(queue, table):
    # reported_at may be 0; the id and reported_at maxima are inclusive.
    assert _list(table, before="0:1") == []
    page = _list(table, before=f"{2**63 - 1}:{2**63 - 1}")
    assert [row.id for row in page] == _expected_ids(table)


def test_none_cursor_selects_the_offset_path(queue):
    assert _list("message_reports", before=None, limit=3) == _list(
        "message_reports", limit=3
    )


@pytest.mark.parametrize(
    "table", ["reports", "message_reports; DROP TABLE x", "", "user_reports "]
)
def test_unknown_table_is_rejected_before_any_sql(table):
    db = _RecordingDB()

    with pytest.raises(ValueError):
        reports._query_report_page(db, table, None, 10, 0, None)
    with pytest.raises(ValueError):
        reports._query_report_page(db, table, None, 10, 0, "1:2")

    assert db.calls == []


# ---------------------------------------------------------------------------
# Filter combinations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("table", TABLES)
def test_cursor_from_another_status_is_a_position_not_a_membership_check(queue, table):
    # The cursor points at a reviewed row while the queue is filtered to
    # pending: the page must be the pending rows older than that position,
    # not "pending rows older than the oldest pending row".
    cursor_row = _list(table, status_filter="reviewed", limit=1)[0]
    cursor = f"{cursor_row.reported_at}:{cursor_row.id}"

    page = _list(
        table, status_filter="pending", limit=reports.MAX_PAGE_SIZE, before=cursor
    )
    expected = [
        row.id
        for row in _list(table, status_filter="pending", limit=reports.MAX_PAGE_SIZE)
        if (row.reported_at, row.id) < (cursor_row.reported_at, cursor_row.id)
    ]

    assert [row.id for row in page] == expected


@pytest.mark.parametrize("table", TABLES)
def test_cursor_query_binds_filter_then_seek_parameters(table):
    db = _RecordingDB()

    reports._query_report_page(db, table, "pending", 7, 0, "123:456")

    ((sql, params),) = db.calls
    assert "WHERE status = ? AND (reported_at, id) < (?, ?)" in sql
    assert "ORDER BY reported_at DESC, id DESC LIMIT ?" in sql
    assert params == ("pending", 123, 456, 7)


@pytest.mark.parametrize("table", TABLES)
def test_cursor_query_without_filter_binds_only_seek_parameters(table):
    db = _RecordingDB()

    reports._query_report_page(db, table, None, 7, 0, "123:456")

    ((sql, params),) = db.calls
    assert "WHERE (reported_at, id) < (?, ?)" in sql
    assert "ORDER BY reported_at DESC, id DESC LIMIT ?" in sql
    assert params == (123, 456, 7)


@pytest.mark.parametrize("table", TABLES)
def test_status_filter_is_bound_not_interpolated(queue, table):
    hostile = "pending' OR 1=1 --"

    assert _list(table, status_filter=hostile, limit=10) == []

    db = _RecordingDB()
    reports._query_report_page(db, table, hostile, 10, 0, "123:456")
    ((_sql, params),) = db.calls
    assert params[0] == hostile
