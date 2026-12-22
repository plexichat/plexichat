"""Work-count regression for the scheduled-message due scan.

``ScheduledMessageService.get_due_messages`` is polled by the dispatcher every
``messaging.dispatch_interval_seconds``. Its predicate used to be a single
``status = 'pending' OR (status = 'failed' AND ...)`` disjunction, which made
SQLite fall back to a MULTI-INDEX OR over the single-column ``status`` index
plus a temp B-tree sort: every tick read *every* pending row (including ones
scheduled days ahead) and *every* failed row, regardless of what was actually
due, so the idle tick cost grew with the whole table.

The test counts SQLite VM instructions for one due scan against the real
``msg_scheduled`` schema. It is deliberately conservative: it does not pin an
absolute number, only that adding 20k not-yet-due pending rows does not make
the scan materially more expensive than a 100-row table.
"""

import sqlite3
import time

import pytest

from src.core.messaging import schema as messaging_schema
from src.core.messaging.services.scheduled import ScheduledMessageService


class _SqliteDB:
    """Minimal Database-shaped adapter over a real sqlite3 connection.

    Counts VM instructions of the statements it runs through a progress
    handler, which is the actual work the engine performs (index entries
    visited, filters evaluated, sorter insertions) rather than a proxy.
    """

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self.vm_steps = 0

    def _tick(self) -> int:
        self.vm_steps += 1
        return 0

    def fetch_all(self, query, params=()):
        self.vm_steps = 0
        self._conn.set_progress_handler(self._tick, 100)
        try:
            rows = self._conn.execute(query, params).fetchall()
        finally:
            self._conn.set_progress_handler(None, 0)
        return [dict(row) for row in rows]

    def execute(self, query, params=()):
        self._conn.execute(query, params)

        class _Cursor:
            rowcount = 0

        return _Cursor()


def _make_db(future_pending: int = 0, failed_history: int = 0) -> _SqliteDB:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(messaging_schema.SCHEMA_SQLITE)
    now = int(time.time() * 1000)
    if future_pending:
        conn.executemany(
            "INSERT INTO msg_scheduled (id, conversation_id, author_id, content, "
            "scheduled_at, status, created_at, updated_at) "
            "VALUES (?, 1, 1, 'later', ?, 'pending', 1, 1)",
            [(i, now + 3_600_000 + i) for i in range(1, future_pending + 1)],
        )
    if failed_history:
        # Exhausted retries: attempts == MAX, next_retry_at NULL. These can
        # never be dispatched again.
        conn.executemany(
            "INSERT INTO msg_scheduled (id, conversation_id, author_id, content, "
            "scheduled_at, status, created_at, updated_at, attempts) "
            "VALUES (?, 1, 1, 'old', ?, 'failed', 1, 1, 5)",
            [(1_000_000 + i, now - 10_000 + i) for i in range(1, failed_history + 1)],
        )
    conn.commit()
    return _SqliteDB(conn)


def _scan_work(db: _SqliteDB) -> int:
    ScheduledMessageService(db).get_due_messages()
    return db.vm_steps


@pytest.mark.messaging
def test_idle_scan_work_does_not_grow_with_future_pending_rows():
    small = _scan_work(_make_db(future_pending=100))
    large = _scan_work(_make_db(future_pending=20_000))
    # Pre-fix the 20k table costs ~140x the 100-row table (MULTI-INDEX OR over
    # the status index, then a temp B-tree sort). Post-fix both are a single
    # empty range seek into (status, scheduled_at, id). Slack of 32 progress
    # units (= 3200 VM instructions) keeps this robust across SQLite builds.
    assert large <= small + 32, (
        f"idle due scan work scales with not-yet-due rows: {small} -> {large}"
    )


@pytest.mark.messaging
def test_due_scan_returns_both_arms_in_order_and_respects_cursor_and_limit():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(messaging_schema.SCHEMA_SQLITE)
    now = int(time.time() * 1000)

    def _insert(row_id, scheduled_at, status, attempts=0, next_retry_at=None):
        conn.execute(
            "INSERT INTO msg_scheduled (id, conversation_id, author_id, content, "
            "scheduled_at, status, created_at, updated_at, attempts, next_retry_at) "
            "VALUES (?, 1, 1, 'x', ?, ?, 1, 1, ?, ?)",
            (row_id, scheduled_at, status, attempts, next_retry_at),
        )

    _insert(10, now - 300, "pending")
    _insert(11, now - 500, "failed", attempts=1, next_retry_at=now - 100)
    _insert(12, now - 100, "pending")
    _insert(13, now - 400, "failed", attempts=1, next_retry_at=now + 60_000)
    _insert(14, now - 200, "failed", attempts=5, next_retry_at=None)
    _insert(15, now + 60_000, "pending")
    conn.commit()

    db = _SqliteDB(conn)
    svc = ScheduledMessageService(db)
    ids = [row["id"] for row in svc.get_due_messages()]
    # Ordered by (scheduled_at, id) across both arms; the future retry, the
    # exhausted retry and the future pending row are all excluded.
    assert ids == [11, 10, 12]

    # The keyset cursor (id > after_id) is applied to both arms.
    ids = [row["id"] for row in svc.get_due_messages(after_id=10)]
    assert ids == [11, 12]

    # The batch cap still bounds the union even with both arms populated.
    capped = svc.get_due_messages(limit=2)
    assert [row["id"] for row in capped] == [11, 10]
