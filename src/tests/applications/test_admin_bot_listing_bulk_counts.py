"""Focused regression: admin bot-application listing must not do per-row counts.

The listing used two correlated COUNT subqueries -- one execution per
application row (an N+1 at the DB engine level). It now issues one ordered page
read plus one bounded grouped read per counter over exactly that page's ids.
These tests pin the call count and the returned values/order with scalar and
attribute assertions only (no timing).
"""

from src.core.applications.manager.admin import (
    AdminMixin,
    _BULK_PAGE_ID_CHUNK_SIZE,
    _iter_page_id_chunks,
)


class _DB:
    """Records every read and serves the three query shapes by SQL fragment."""

    def __init__(self, apps, approved, pending):
        self.apps = apps
        self.approved = approved
        self.pending = pending
        self.calls = []

    def fetch_all(self, sql, params=()):
        query = " ".join(sql.split())
        self.calls.append((query, tuple(params)))
        if "FROM app_applications a" in query:
            return self.apps
        if "FROM app_approved_bots" in query:
            ids = set(params[1:])
            return [
                dict(row)
                for row in self.approved
                if int(row["application_id"]) in ids
            ]
        if "FROM app_bot_requests" in query:
            ids = set(params[1:])
            return [
                dict(row)
                for row in self.pending
                if int(row["application_id"]) in ids
            ]
        raise AssertionError("unexpected query: " + query)


def _manager(db):
    mgr = AdminMixin.__new__(AdminMixin)
    mgr._db = db
    return mgr


def test_listing_uses_two_bulk_aggregates_and_preserves_order_and_values():
    apps = [
        {
            "id": 3,
            "name": "c",
            "owner_id": 30,
            "bot_id": None,
            "icon_url": None,
            "created_at": 300,
        },
        {
            "id": 1,
            "name": "a",
            "owner_id": 10,
            "bot_id": 123,
            "icon_url": "u",
            "created_at": 100,
        },
        {
            "id": 2,
            "name": "b",
            "owner_id": 20,
            "bot_id": None,
            "icon_url": None,
            "created_at": 200,
        },
    ]
    approved = [
        {"application_id": 1, "usage_count": 2},
        {"application_id": 3, "usage_count": 1},
        {"application_id": 999, "usage_count": 5},  # outside the page
    ]
    pending = [
        {"application_id": 2, "usage_count": 3},
        {"application_id": 999, "usage_count": 9},  # outside the page
    ]
    db = _DB(apps, approved, pending)

    result = _manager(db).get_admin_bot_applications(limit=10, offset=0)

    assert [row["id"] for row in result] == [3, 1, 2]
    assert [row["approved_servers"] for row in result] == [1, 2, 0]
    assert [row["pending_requests"] for row in result] == [0, 0, 3]
    assert result[1]["bot_id"] == "123"
    assert result[1]["name"] == "a"
    # One page read + one grouped read per counter; not one per row.
    assert len(db.calls) == 3
    assert "ORDER BY a.created_at DESC" in db.calls[0][0]
    for query, params in db.calls[1:]:
        assert "GROUP BY application_id" in query
        assert set(params[1:]) == {1, 2, 3}


def test_bulk_ids_are_chunked_without_reordering():
    ids = list(range(1, _BULK_PAGE_ID_CHUNK_SIZE * 2 + 3))
    chunks = list(_iter_page_id_chunks(ids))

    assert len(chunks) == 3
    assert all(len(chunk) <= _BULK_PAGE_ID_CHUNK_SIZE for chunk in chunks)
    assert [value for chunk in chunks for value in chunk] == ids
