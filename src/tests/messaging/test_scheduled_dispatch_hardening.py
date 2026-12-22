"""Regressions for bounded, atomic, retryable scheduled-message dispatch.

Every test here fails against the original implementation: the unbounded
full-table due scan, the unguarded UPDATE (duplicate sends), permanent failure,
check-then-INSERT quota race, unbounded result list, and the missing scheduler.
"""

import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.core.messaging import schema as messaging_schema
from src.core.messaging.services.scheduled import (
    ScheduledMessageDispatcher,
    ScheduledMessageService,
    _SCHEDULED_COLUMNS,
)


def _row(scheduled_id=1, attempts=0, status="pending", next_retry_at=None):
    return {
        "id": scheduled_id,
        "conversation_id": 2,
        "author_id": 3,
        "content": "queued",
        "scheduled_at": int(time.time() * 1000) - 1000,
        "status": status,
        "message_id": None,
        "created_at": 1,
        "updated_at": 1,
        "attachments": None,
        "attempts": attempts,
        "next_retry_at": next_retry_at,
    }


class _DB:
    def __init__(self, rows=None, count=0, rowcount=1):
        self.rows = list(rows or [])
        self.count = count
        self.rowcount = rowcount
        self.queries = []
        self.executed = []

    def fetch_one(self, query, params=()):
        self.queries.append((query, params))
        if "COUNT(*)" in query:
            return (self.count,)
        return None

    def fetch_all(self, query, params=()):
        self.queries.append((query, params))
        if "FROM msg_scheduled" in query:
            return list(self.rows)
        return []

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))
        rc = self.rowcount

        class _Cursor:
            rowcount = rc

            def close(self):
                pass

        return _Cursor()


class _Messaging:
    def __init__(self):
        self.sent = []

    def send_message(self, **kwargs):
        self.sent.append(kwargs)
        return SimpleNamespace(id=len(self.sent) + 100)


class _Participants:
    @staticmethod
    def is_participant(conversation_id, user_id):
        return True


def _future_ms():
    return int(time.time() * 1000) + 600_000


@pytest.mark.messaging
class TestScheduledDispatchHardening:
    def test_due_scan_is_bounded_keyset(self):
        db = _DB(rows=[_row(10), _row(11)])
        svc = ScheduledMessageService(db)
        rows = svc.get_due_messages(after_id=10, limit=10**9)
        scan = [q for q, _ in db.queries if "FROM msg_scheduled" in q]
        assert len(scan) == 1
        query, params = db.queries[[q for q, _ in db.queries].index(scan[0])]
        assert "ORDER BY scheduled_at ASC, id ASC" in query
        assert "LIMIT ?" in query and "id > ?" in query
        # Every bounded arm and the outer merge cap the batch, so a huge
        # caller limit is clamped on all three.
        assert params.count(svc.MAX_DUE_BATCH) == 3
        assert params.count(10) == 2  # keyset cursor threaded into both arms
        assert len(rows) == 2

    def test_lost_claim_never_sends(self):
        db = _DB(rows=[_row()], rowcount=0)  # another worker won the CAS
        svc = ScheduledMessageService(db)
        messaging = _Messaging()
        results = svc.dispatch_due_messages(messaging)
        assert results == [], "lost claim must not be reported as processed"
        assert messaging.sent == [], "duplicate send after losing the claim"
        # Select the claim, not the stale-claim recovery sweep that also
        # mentions the 'dispatching' state.
        claims = [q for q, _ in db.executed if "SET status = 'dispatching'" in q]
        assert claims and "WHERE id = ? AND (" in claims[0]
        assert "status = 'pending'" in claims[0]

    def test_failed_send_retries_with_backoff_and_clamps(self):
        db = _DB()
        svc = ScheduledMessageService(db)
        svc._get_timestamp = lambda: 1_000_000
        svc.mark_failed(5, "transient", 0)
        query, params = db.executed[-1]
        assert "status = 'failed'" in query
        assert "attempts = ?" in query and "next_retry_at = ?" in query
        assert params[0] == 1
        assert params[1] == 1_000_000 + svc.RETRY_BASE_DELAY_MS
        # Exhausting the budget stops retrying (next_retry_at NULL).
        svc.mark_failed(5, "still down", svc.MAX_DELIVERY_ATTEMPTS - 1)
        assert db.executed[-1][1][0] == svc.MAX_DELIVERY_ATTEMPTS
        assert db.executed[-1][1][1] is None
        # Backoff is clamped, not unbounded.
        svc.RETRY_MAX_DELAY_MS = 1_000
        svc.mark_failed(5, "clamp", 0)
        assert db.executed[-1][1][1] == 1_000_000 + 1_000

    def test_quota_is_enforced_by_the_insert_itself(self):
        db = _DB(count=0, rowcount=0)  # pre-check passes, INSERT guard loses
        svc = ScheduledMessageService(db, _Participants())
        with pytest.raises(ValueError, match="Maximum 50 scheduled messages"):
            svc.create_scheduled_message(1, 2, "later", _future_ms())
        inserts = [q for q, _ in db.executed if "INSERT INTO msg_scheduled" in q]
        assert len(inserts) == 1
        assert "SELECT COUNT(*) FROM msg_scheduled" in inserts[0]
        assert "< ?" in inserts[0]

    def test_results_accumulation_is_bounded(self):
        rows = [
            _row(i)
            for i in range(1, ScheduledMessageService.MAX_DISPATCH_PER_TICK + 60)
        ]
        db = _DB(rows=rows)
        svc = ScheduledMessageService(db)
        results = svc.dispatch_due_messages(_Messaging())
        assert len(results) == svc.MAX_DISPATCH_PER_TICK

    def test_dispatcher_start_is_idempotent_and_interval_gated(self):
        db = _DB(rows=[])
        disabled = ScheduledMessageDispatcher(db, {"dispatch_interval_seconds": 0})
        assert disabled.start() is False
        worker = ScheduledMessageDispatcher(db, {"dispatch_interval_seconds": 1})
        worker._run_forever = lambda: None
        assert worker.start() is True
        assert worker.start() is False
        worker.stop()

    def test_dispatcher_run_once_reports_counts(self):
        db = _DB(rows=[_row(1), _row(2)])
        worker = ScheduledMessageDispatcher(
            db, {"dispatch_interval_seconds": 1}, messaging_module=_Messaging()
        )
        stats = worker.run_once()
        assert stats == {"processed": 2, "dispatched": 2, "failed": 0}

    def test_dispatcher_backs_off_on_errors(self, monkeypatch):
        worker = ScheduledMessageDispatcher(_DB(), {"dispatch_interval_seconds": 1})
        sleeps = []

        def _boom():
            raise RuntimeError("cycle failed")

        monkeypatch.setattr(worker, "run_once", _boom)
        monkeypatch.setattr(worker, "_max_backoff_seconds", lambda: 2)

        def _sleep(seconds):
            sleeps.append(seconds)
            worker._is_running = False  # one cycle is enough

        monkeypatch.setattr(time, "sleep", _sleep)
        worker._is_running = True
        worker._run_forever()
        assert sleeps and sleeps[0] <= 2, "a failing cycle must sleep/back off"

    def test_schema_columns_match_positional_mapper(self):
        conn = sqlite3.connect(":memory:")
        conn.executescript(messaging_schema.SCHEMA_SQLITE)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(msg_scheduled)")]
        assert cols == list(_SCHEDULED_COLUMNS)

    def test_schema_and_migration_mirror_retry_columns(self):
        assert "attempts INTEGER NOT NULL DEFAULT 0" in messaging_schema.SCHEMA_SQLITE
        assert "next_retry_at INTEGER" in messaging_schema.SCHEMA_SQLITE
        assert "idx_msg_sched_due" in messaging_schema.SCHEMA_SQLITE
        root = Path(messaging_schema.__file__).resolve().parents[2]
        migration = root / "core/migrations/migrations/020_scheduled_retry_columns.py"
        assert migration.is_file()
        text = migration.read_text()
        assert "attempts" in text and "next_retry_at" in text
        assert "idx_msg_sched_due" in text
