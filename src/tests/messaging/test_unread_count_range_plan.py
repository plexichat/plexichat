"""PERF: unread counts must scan the unread window, not the whole history.

``MessageStatusRepository.get_unread_count`` / ``get_all_unread_counts``
guarded the read position with
``(p.last_read_message_id IS NULL OR m.id > p.last_read_message_id)``. An OR
is opaque to the query planner, so the ``m.id`` predicate never became an
index constraint: every unread read walked each conversation's entire history
from ``joined_at`` through the ``(conversation_id, created_at)`` index and
discarded the already-read prefix row by row. On a 100-conversation /
5 000-message-per-conversation backlog with 99% of the history read this cost
~97 ms per aggregate call and ~0.68 ms per channel; substituting
``COALESCE(last_read_message_id, <int64 min>)`` keeps the predicate a plain
``m.id > ?`` range and the same calls cost ~8 ms and ~0.08 ms with identical
counts.

These tests pin the plan, the bound parameter and the unchanged counts
(NULL read position, partial read, late joiner, own/system/deleted rows).
The fixture uses the real messaging schema so the planner has exactly the
index choices it has in production.
"""

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.messaging.repositories.message_status import (
    _MIN_MESSAGE_ID_BOUND,
    MessageStatusRepository,
)
from src.core.messaging.schema import SCHEMA_SQLITE


class _SqliteFacade:
    """DB facade that records every statement the repository issues."""

    def __init__(self, conn):
        self.conn = conn
        self.fetch_calls = []

    def fetch_all(self, query, params):
        self.fetch_calls.append((query, params))
        cursor = self.conn.execute(query, params)
        columns = [description[0] for description in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def fetch_one(self, query, params):
        self.fetch_calls.append((query, params))
        cursor = self.conn.execute(query, params)
        columns = [description[0] for description in cursor.description]
        row = cursor.fetchone()
        return dict(zip(columns, row)) if row else None


@pytest.fixture
def facade():
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys=OFF")
    for statement in split_sql_statements(SCHEMA_SQLITE):
        try:
            conn.execute(statement)
        except sqlite3.Error:  # pragma: no cover - optional extension tables
            continue
    rows = []
    # Conversation 10: never opened (NULL read position), 600 unread messages
    # plus an own message, a system message and a deleted one that must not
    # count.
    rows += [(10_000 + mid, 10, 2, "text", mid * 10, 0) for mid in range(1, 601)]
    rows += [
        (10_601, 10, 1, "text", 6010, 0),
        (10_602, 10, 2, "system", 6020, 0),
        (10_603, 10, 2, "text", 6030, 1),
    ]
    # Conversation 11: partially read at 20_026 => 25 unread of a 51-row window.
    rows += [(20_000 + mid, 11, 2, "text", mid * 10, 0) for mid in range(1, 52)]
    # Conversation 12: late joiner; messages before joined_at do not count.
    rows += [(30_000 + mid, 12, 2, "text", mid * 10, 0) for mid in range(1, 601)]
    # Conversation 13 belongs to another user.
    rows += [(40_000 + mid, 13, 2, "text", mid * 10, 0) for mid in range(1, 11)]
    conn.executemany(
        "INSERT INTO msg_messages "
        "(id, conversation_id, author_id, content, message_type, created_at,"
        " updated_at, deleted) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (mid, conv, author, "hello", mtype, created, created, deleted)
            for mid, conv, author, mtype, created, deleted in rows
        ],
    )
    conn.executemany(
        "INSERT INTO msg_participants "
        "(id, conversation_id, user_id, joined_at, last_read_message_id) "
        "VALUES (?, ?, ?, ?, ?)",
        [
            (1, 10, 1, 0, None),
            (2, 10, 2, 0, None),
            (3, 11, 1, 0, 20_026),
            (4, 12, 1, 3000, None),
            (5, 13, 2, 0, None),
        ],
    )
    conn.commit()
    yield _SqliteFacade(conn)
    conn.close()


def _plan(facade, call_index=0):
    query, params = facade.fetch_calls[call_index]
    return "\n".join(
        row[3] for row in facade.conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


@pytest.mark.messaging
class TestUnreadCountRangePlan:
    def test_aggregate_plan_constrains_the_message_scan_by_id_range(self, facade):
        MessageStatusRepository(facade).get_all_unread_counts(1)

        plan = _plan(facade)
        assert "SEARCH m" in plan, plan
        # The pre-fix OR guard left only ``conversation_id=?`` (or a
        # created_at range) and scanned the whole history.
        assert "id>?" in plan or "rowid>?" in plan, plan

    def test_single_conversation_plan_constrains_the_message_scan(self, facade):
        MessageStatusRepository(facade).get_unread_count(1, 11)

        plan = _plan(facade)
        assert "SEARCH m" in plan, plan
        assert "id>?" in plan or "rowid>?" in plan, plan

    def test_read_position_is_bound_as_an_int64_minimum(self, facade):
        repo = MessageStatusRepository(facade)
        repo.get_all_unread_counts(1)
        repo.get_unread_count(1, 11)

        for _, params in facade.fetch_calls:
            assert _MIN_MESSAGE_ID_BOUND in params
            assert None not in params

    def test_counts_are_unchanged(self, facade):
        repo = MessageStatusRepository(facade)

        # 600 plain messages; the own, system and deleted rows are excluded.
        assert repo.get_unread_count(1, 10) == 600
        # 20_027..20_051 only.
        assert repo.get_unread_count(1, 11) == 25
        # Joined at 3000 => created_at >= 3000 => ids 30_300..30_600.
        assert repo.get_unread_count(1, 12) == 301
        # Not a participant: no row, zero.
        assert repo.get_unread_count(1, 13) == 0

        counts = repo.get_all_unread_counts(1)
        assert counts == {10: 600, 11: 25, 12: 301}

    def test_aggregate_issues_one_statement(self, facade):
        MessageStatusRepository(facade).get_all_unread_counts(1)
        assert len(facade.fetch_calls) == 1
