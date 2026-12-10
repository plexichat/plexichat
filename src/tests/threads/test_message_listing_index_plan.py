"""Thread reply pages must be index-backed, not sorted in a temp B-tree.

``get_messages`` pages a thread's replies by ``message_id`` (DESC for the
first/before page, ASC for the after cursor). ``thread_messages`` only had a
``(thread_id, created_at)`` index, so SQLite materialised every reply of the
thread into a TEMP B-tree before applying LIMIT: one short page cost grew with
the whole thread history. ``(thread_id, message_id)`` lets the equality filter,
the cursor range and the ORDER BY resolve from a single index scan, so LIMIT
stops early. These tests run EXPLAIN QUERY PLAN over the real schemas so a
removed or malformed index fails loudly.
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.messaging.schema import SCHEMA_SQLITE as MESSAGING_SCHEMA
from src.core.threads.schema import SCHEMA

pytestmark = pytest.mark.unit

_BASE = (
    "SELECT tm.id, tm.thread_id, tm.message_id, tm.user_id, "
    "m.author_id, m.content, tm.created_at "
    "FROM thread_messages tm "
    "JOIN msg_messages m ON tm.message_id = m.id "
    "WHERE tm.thread_id = ? AND m.deleted = 0"
)
_DESC = _BASE + " ORDER BY tm.message_id DESC LIMIT ?"
_BEFORE = _BASE + " AND tm.message_id < ? ORDER BY tm.message_id DESC LIMIT ?"
_AFTER = _BASE + " AND tm.message_id > ? ORDER BY tm.message_id ASC LIMIT ?"
_REMOVE_LOOKUP = (
    "SELECT id, user_id FROM thread_messages WHERE thread_id = ? AND message_id = ?"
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


def _thread_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    for schema in (SCHEMA, MESSAGING_SCHEMA):
        for stmt in _statements(schema):
            conn.execute(stmt)
    return conn


def _plan(sql: str, params: tuple) -> str:
    conn = _thread_db()
    try:
        rows = conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    finally:
        conn.close()
    return " | ".join(row[3] for row in rows)


def test_schema_declares_thread_message_page_index():
    assert "idx_thread_msg_thread_message" in SCHEMA


@pytest.mark.parametrize(
    "sql,params",
    [
        (_DESC, (42, 50)),
        (_BEFORE, (42, 500, 50)),
        (_AFTER, (42, 500, 50)),
    ],
)
def test_thread_message_pages_use_index_without_temp_sort(sql, params):
    plan = _plan(sql, params)
    assert "idx_thread_msg_thread_message" in plan, plan
    assert "TEMP B-TREE" not in plan.upper(), plan


def test_remove_message_lookup_uses_thread_message_index():
    plan = _plan(_REMOVE_LOOKUP, (42, 55))
    assert "idx_thread_msg_thread_message" in plan, plan
