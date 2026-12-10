"""PERF: a bulk read ack must scan the unread window, not the whole history.

``MessageStatusRepository.batch_mark_read_bulk`` resolves the messages a bulk
ack has to stamp with a read receipt by joining every acked conversation
against ``msg_messages`` between the caller's last-read position and the ack
cursor. The optional bounds used to be guarded with
``(r.up_to_id IS NULL OR m.id <= r.up_to_id)``: an OR is opaque to the query
planner, so the id predicates never became index constraints and every bulk
ack walked each conversation's entire history only to discard the already-read
prefix in Python. Binding a missing bound as an int64 extreme keeps the
predicates plain comparisons, so the ``(conversation_id, id, deleted)`` index
serves the range. These tests pin the plan, the bound normalisation and the
rows that get receipts.
"""

import sqlite3

import pytest

from src.core.messaging.repositories.message_status import (
    _MAX_MESSAGE_ID_BOUND,
    _MIN_MESSAGE_ID_BOUND,
    MessageStatusRepository,
)

# Only the columns the receipt scan touches; the indexes mirror the messaging
# schema so the planner has the same choices it has in production.
SCHEMA = (
    "CREATE TABLE msg_messages ("
    " id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL,"
    " author_id INTEGER NOT NULL, created_at INTEGER NOT NULL,"
    " deleted INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX idx_msg_messages_conv ON msg_messages(conversation_id)",
    "CREATE INDEX idx_msg_messages_conv_author "
    "ON msg_messages(conversation_id, author_id)",
    "CREATE INDEX idx_msg_messages_conv_id_deleted "
    "ON msg_messages(conversation_id, id, deleted)",
    "CREATE TABLE msg_participants ("
    " id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL,"
    " user_id INTEGER NOT NULL, joined_at INTEGER NOT NULL,"
    " last_read_message_id INTEGER, UNIQUE(conversation_id, user_id))",
    "CREATE TABLE msg_message_status ("
    " id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL,"
    " user_id INTEGER NOT NULL, status TEXT NOT NULL, timestamp INTEGER NOT NULL,"
    " UNIQUE(message_id, user_id))",
)


class _SqliteFacade:
    """DB facade that records the receipt SELECT and applies the batched writes."""

    def __init__(self, conn):
        self.conn = conn
        self.fetch_calls = []
        self.exec_calls = []

    def fetch_all(self, query, params):
        self.fetch_calls.append((query, params))
        cursor = self.conn.execute(query, params)
        columns = [description[0] for description in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def execute_many(self, query, params_list, auto_commit=True):
        self.exec_calls.append(list(params_list))
        self.conn.executemany(query, params_list)


@pytest.fixture
def facade():
    conn = sqlite3.connect(":memory:")
    for ddl in SCHEMA:
        conn.execute(ddl)
    # Conversation 10 holds a 600-message history; conversation 11 a short one.
    conn.executemany(
        "INSERT INTO msg_messages "
        "(id, conversation_id, author_id, created_at, deleted) "
        "VALUES (?, ?, ?, ?, 0)",
        [(mid, 10, 2, mid * 10) for mid in range(1, 601)]
        + [(mid, 11, 2, mid * 10) for mid in range(1000, 1051)],
    )
    conn.executemany(
        "INSERT INTO msg_participants "
        "(id, conversation_id, user_id, joined_at) VALUES (?, ?, ?, ?)",
        [(1, 10, 1, 0), (2, 11, 1, 0)],
    )
    yield _SqliteFacade(conn)
    conn.close()


def _plan(facade):
    query, params = facade.fetch_calls[0]
    return "\n".join(
        row[3] for row in facade.conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


@pytest.mark.messaging
class TestBulkReadRangePlan:
    def test_missing_bounds_are_bound_as_int64_extremes(self, facade):
        MessageStatusRepository(facade).batch_mark_read_bulk(
            1, [(10, None, None), (11, 1020, 1005)], timestamp=1
        )

        _, params = facade.fetch_calls[0]
        assert None not in params
        assert _MAX_MESSAGE_ID_BOUND in params
        assert _MIN_MESSAGE_ID_BOUND in params

    def test_plan_constrains_the_message_scan_by_id_range(self, facade):
        MessageStatusRepository(facade).batch_mark_read_bulk(
            1, [(10, None, None), (11, 1020, 1005)], timestamp=1
        )

        plan = _plan(facade)
        assert "SEARCH m" in plan, plan
        # Both bounds must survive as index constraints; the pre-fix OR guard
        # left only ``conversation_id=?`` and scanned the whole history.
        assert "id>?" in plan or "rowid>?" in plan, plan
        assert "id<?" in plan or "rowid<?" in plan, plan

    def test_only_messages_inside_the_range_get_receipts(self, facade):
        counts = MessageStatusRepository(facade).batch_mark_read_bulk(
            1, [(10, 500, 100), (11, None, None)], timestamp=1
        )

        assert counts == {10: 400, 11: 51}
        written = [row[1] for chunk in facade.exec_calls for row in chunk]
        assert sorted(written) == list(range(101, 501)) + list(range(1000, 1051))
