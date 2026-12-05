"""A worker past its dispatch lease must not complete/re-fail a re-claimed row.

Every API/worker node runs the same scheduled-message dispatcher against one
shared database. A claim is bounded by ``DISPATCH_LEASE_MS``: if a worker dies
(or its send stalls past the lease), a sibling reclaims the row and posts it.
The first worker may still finish late. Before the claim stamp was threaded
into the completion writes, that late worker could flip a row the sibling had
already re-claimed/dispatched back to 'failed' (re-queueing a post that had
already gone out) or ack a row it no longer owned. These tests use one shared
stateful DB stub and assert scalar/attribute outcomes only -- no sleeps, no
timing assertions.

Run with: pytest src/tests/messaging/test_scheduled_stale_completion_guard.py -q -n 0
"""

import pytest

from src.core.messaging.services.scheduled import ScheduledMessageService

SCHEDULED_ID = 77


def _row():
    return {
        "id": SCHEDULED_ID,
        "conversation_id": 1,
        "author_id": 2,
        "content": "post exactly once",
        "scheduled_at": 1,
        "status": "pending",
        "message_id": None,
        "created_at": 1,
        "updated_at": 1,
        "attachments": None,
        "attempts": 0,
        "next_retry_at": None,
    }


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _SharedDB:
    """Stateful DB stub that enforces the status + claim-stamp CAS guards."""

    def __init__(self):
        self.rows = {SCHEDULED_ID: _row()}

    def fetch_all(self, query, params=()):
        if "FROM msg_scheduled" in query:
            return [dict(row) for row in self.rows.values()]
        return []

    def fetch_one(self, query, params=()):
        if "FROM srv_channels" in query:
            return (10, 20)
        return None

    def execute(self, query, params=(), auto_commit=True):
        row = self.rows.get(SCHEDULED_ID)

        # Claim: pending/failed -> dispatching, single winner by rowcount.
        if "SET status = 'dispatching'" in query:
            if row is not None and row["status"] in ("pending", "failed"):
                row["status"] = "dispatching"
                row["updated_at"] = params[0]
                return _Cursor(1)
            return _Cursor(0)

        # Completion writes carry the claim stamp as the final parameter.
        if "SET status = 'dispatched'" in query:
            stamp = params[3] if len(params) >= 4 else None
            if (
                row is not None
                and row["status"] == "dispatching"
                and (stamp is None or row["updated_at"] == stamp)
            ):
                row["status"] = "dispatched"
                row["message_id"] = params[0]
                row["updated_at"] = params[1]
                return _Cursor(1)
            return _Cursor(0)

        if "SET status = 'failed'" in query:
            stamp = params[4] if len(params) >= 5 else None
            if (
                row is not None
                and row["status"] == "dispatching"
                and (stamp is None or row["updated_at"] == stamp)
            ):
                row["status"] = "failed"
                row["attempts"] = params[0]
                row["next_retry_at"] = params[1]
                row["updated_at"] = params[2]
                return _Cursor(1)
            return _Cursor(0)

        if "SET status = 'pending'" in query:
            if row is not None and row["status"] == "dispatching":
                row["status"] = "pending"
            return _Cursor(1)

        return _Cursor(1)


@pytest.mark.messaging
class TestScheduledStaleCompletionGuard:
    def test_late_failure_cannot_requeue_a_sibling_claim(self):
        db = _SharedDB()
        worker_a = ScheduledMessageService(db)
        worker_b = ScheduledMessageService(db)

        worker_a._get_timestamp = lambda: 1_000
        worker_b._get_timestamp = lambda: 400_000

        assert worker_a._claim_due(SCHEDULED_ID, claim_stamp=1_000) is True
        # Lease lapses; B reclaims and takes a fresh claim.
        db.execute(
            "UPDATE msg_scheduled SET status = 'pending' WHERE status = 'dispatching'"
        )
        assert worker_b._claim_due(SCHEDULED_ID, claim_stamp=400_000) is True
        worker_b.mark_dispatched(
            SCHEDULED_ID, 9001, claim_stamp=400_000
        )

        # A's stalled send finally fails: it must not re-queue a delivered row.
        worker_a.mark_failed(
            SCHEDULED_ID, "late transport error", 0, claim_stamp=1_000
        )

        row = db.rows[SCHEDULED_ID]
        assert row["status"] == "dispatched"
        assert row["message_id"] == 9001
        assert row["attempts"] == 0

    def test_late_failure_cannot_steal_a_sibling_inflight_claim(self):
        db = _SharedDB()
        worker_a = ScheduledMessageService(db)
        worker_b = ScheduledMessageService(db)
        worker_a._get_timestamp = lambda: 1_000
        worker_b._get_timestamp = lambda: 400_000

        assert worker_a._claim_due(SCHEDULED_ID, claim_stamp=1_000) is True
        db.execute(
            "UPDATE msg_scheduled SET status = 'pending' WHERE status = 'dispatching'"
        )
        assert worker_b._claim_due(SCHEDULED_ID, claim_stamp=400_000) is True

        worker_a.mark_failed(
            SCHEDULED_ID, "late transport error", 0, claim_stamp=1_000
        )

        row = db.rows[SCHEDULED_ID]
        assert row["status"] == "dispatching"
        assert row["updated_at"] == 400_000
        assert row["attempts"] == 0

    def test_late_dispatched_cannot_ack_a_sibling_inflight_claim(self):
        db = _SharedDB()
        worker_a = ScheduledMessageService(db)
        worker_b = ScheduledMessageService(db)
        worker_a._get_timestamp = lambda: 1_000
        worker_b._get_timestamp = lambda: 400_000

        assert worker_a._claim_due(SCHEDULED_ID, claim_stamp=1_000) is True
        db.execute(
            "UPDATE msg_scheduled SET status = 'pending' WHERE status = 'dispatching'"
        )
        assert worker_b._claim_due(SCHEDULED_ID, claim_stamp=400_000) is True

        worker_a.mark_dispatched(SCHEDULED_ID, 1234, claim_stamp=1_000)

        row = db.rows[SCHEDULED_ID]
        assert row["status"] == "dispatching"
        assert row["message_id"] is None

    def test_current_claim_stamp_still_completes(self):
        db = _SharedDB()
        svc = ScheduledMessageService(db)
        svc._get_timestamp = lambda: 5_000

        assert svc._claim_due(SCHEDULED_ID, claim_stamp=5_000) is True
        svc.mark_failed(SCHEDULED_ID, "transient", 0, claim_stamp=5_000)

        row = db.rows[SCHEDULED_ID]
        assert row["status"] == "failed"
        assert row["attempts"] == 1
        assert row["next_retry_at"] == 5_000 + svc.RETRY_BASE_DELAY_MS

    def test_claim_stamp_is_threaded_by_dispatch_loop(self):
        """The dispatch loop must pass its claim stamp to BOTH completion writes."""
        import inspect

        source = inspect.getsource(ScheduledMessageService.dispatch_due_messages)
        assert "claim_stamp = self._get_timestamp()" in source
        # Both completion writes must receive the stamp, not just the claim.
        assert source.count("claim_stamp=claim_stamp") >= 2
