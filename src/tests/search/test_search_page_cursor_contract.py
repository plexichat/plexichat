"""Contract tests for search page cursors.

``next_cursor`` is the documented end-of-results sentinel: a client keeps
paging only while it is non-null. A page that happened to be exactly full used
to hand back a cursor even when the backend was exhausted, so the client paid
for one extra request that returned nothing. These tests pin the sentinel for
the shared offset implementation (SQLite FTS5 in tests) and for the PostgreSQL
keyset override, which must agree on the same contract.
"""

from __future__ import annotations

import pytest

from src.core.search.indexer.postgres import PostgresIndexer

pytestmark = [pytest.mark.search]


# ---------------------------------------------------------------------------
# Shared offset implementation (SQLite FTS5 is the concrete backend in tests)
# ---------------------------------------------------------------------------


def _index_messages(manager, count: int) -> None:
    for index in range(count):
        manager.index_message(
            2000 + index,
            f"cursorcontract token{index}",
            {"author_id": 1, "conversation_id": 1, "created_at": 1000 + index},
        )


def test_offset_last_exactly_full_page_has_no_cursor(search_manager):
    _index_messages(search_manager, 2)
    indexer = search_manager._indexer

    results, cursor = indexer.search_messages_page(query="cursorcontract", limit=2)

    assert len(results) == 2
    assert cursor is None


def test_offset_page_walk_returns_each_result_once(search_manager):
    _index_messages(search_manager, 3)
    indexer = search_manager._indexer

    first, cursor = indexer.search_messages_page(query="cursorcontract", limit=2)
    assert len(first) == 2
    assert cursor is not None

    second, cursor = indexer.search_messages_page(
        query="cursorcontract", limit=2, cursor=cursor
    )
    assert len(second) == 1
    assert cursor is None

    ids = [result.id for result in first + second]
    assert len(ids) == len(set(ids)) == 3


def test_offset_empty_result_has_no_cursor(search_manager):
    indexer = search_manager._indexer

    results, cursor = indexer.search_messages_page(query="no-such-term-anywhere")

    assert results == []
    assert cursor is None


# ---------------------------------------------------------------------------
# PostgreSQL keyset override
# ---------------------------------------------------------------------------


class _FakeDB:
    """Returns canned rows and records the LIMIT each page asks for."""

    def __init__(self, rows):
        self.rows = list(rows)
        self.selects = []

    def execute(self, query, params=None):
        return None

    def fetch_one(self, query, params=None):
        return {"?": 1}

    def fetch_all(self, query, params=None):
        self.selects.append((query, tuple(params or ())))
        return list(self.rows)


def _pg(rows):
    db = _FakeDB(rows)
    indexer = PostgresIndexer(db)
    indexer.initialize()
    return db, indexer


def _message_rows(count: int):
    return [
        {
            "message_id": 900 - index,
            "content": "x",
            "author_id": 1,
            "conversation_id": 1,
            "server_id": None,
            "channel_id": None,
            "created_at": 1000 - index,
            "has_attachments": False,
            "is_pinned": False,
            "rank": float(count - index),
        }
        for index in range(count)
    ]


def _user_rows(count: int):
    return [
        {
            "user_id": 900 - index,
            "username": f"user{index}",
            "display_name": None,
            "is_bot": False,
            "rank": float(count - index),
        }
        for index in range(count)
    ]


def _server_rows(count: int):
    return [
        {
            "server_id": 900 - index,
            "name": f"server{index}",
            "description": "",
            "category": None,
            "tags": "",
            "member_count": 1,
            "rank": float(count - index),
        }
        for index in range(count)
    ]


@pytest.mark.parametrize(
    "row_count, expect_cursor",
    [(1, False), (2, False), (3, True)],
)
def test_postgres_message_cursor_matches_exhaustion(row_count, expect_cursor):
    db, indexer = _pg(_message_rows(row_count))

    results, cursor = indexer.search_messages_page("needle", limit=2)

    assert len(results) == min(row_count, 2)
    assert (cursor is not None) is expect_cursor
    # The query asks for one lookahead row so a full final page is decidable.
    assert db.selects[-1][1][-1] == 3


def test_postgres_message_cursor_points_at_last_returned_row():
    _db, indexer = _pg(_message_rows(3))

    results, cursor = indexer.search_messages_page("needle", limit=2)

    assert indexer._decode_cursor(cursor)["id"] == results[-1].message_id


@pytest.mark.parametrize(
    "search, rows",
    [("search_users_page", _user_rows), ("search_servers_page", _server_rows)],
)
def test_postgres_full_final_page_has_no_cursor(search, rows):
    _db, indexer = _pg(rows(2))

    results, cursor = getattr(indexer, search)("needle", limit=2)

    assert len(results) == 2
    assert cursor is None
