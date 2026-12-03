"""Scheduled-message dispatch must be claimed atomically across nodes.

Every API/worker node runs the same scheduled-message cron against the SAME
database. ``get_due_messages`` only SELECTs due 'pending' rows; the old dispatch
path posted each of them and only afterwards flipped the row to 'dispatched'.
Two nodes that read the same row in one cron tick therefore both called
``send_message`` and posted the content twice. The fix claims the row first with
a single conditional UPDATE (``status = 'pending' -> 'dispatching'``) guarded by
an affected-row count, so exactly one node may send it.

These tests use one shared DB stub backing two service instances ("nodes") and
assert scalar/attribute outcomes only -- no sleeps, no timing assertions.

Run with: pytest src/tests/messaging/test_scheduled_dispatch_atomic_claim.py -q -n 0
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.core.messaging.services.scheduled import ScheduledMessageService

SCHEDULED_ID = 999
CONVERSATION_ID = 4242
USER_ID = 7
CHANNEL_ID = 100
SERVER_ID = 200


def _due_row():
    return {
        "id": SCHEDULED_ID,
        "conversation_id": CONVERSATION_ID,
        "author_id": USER_ID,
        "content": "queued once, must be posted once",
        "scheduled_at": 1,
        "status": "pending",
        "message_id": None,
        "created_at": 1,
        "updated_at": 1,
        "attachments": None,
    }


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _SharedDB:
    """One shared DB backing two 'nodes'; both read the same due-row snapshot."""

    def __init__(self, rows):
        self.rows = {row["id"]: dict(row) for row in rows}
        # Both nodes run get_due_messages() before either claims: freeze the
        # exact check-phase snapshot the race depends on.
        self.due_snapshot = [dict(row) for row in rows]
        self.executed = []

    def fetch_one(self, query, params=()):
        if "FROM srv_channels" in query:
            return (CHANNEL_ID, SERVER_ID)
        if "FROM msg_scheduled" in query:
            row = self.rows.get(params[0])
            return dict(row) if row is not None else None
        if "COUNT(*)" in query:
            return (0,)
        return None

    def fetch_all(self, query, params=()):
        if "FROM msg_scheduled" in query:
            return [dict(row) for row in self.due_snapshot]
        return []

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))

        # Atomic claim: pending -> dispatching, single winner by rowcount.
        if "SET status = 'dispatching'" in query and "status = 'pending'" in query:
            row = self.rows.get(params[1])
            if row is not None and row["status"] == "pending":
                row["status"] = "dispatching"
                row["updated_at"] = params[0]
                return _Cursor(1)
            return _Cursor(0)

        # Lease reclaim: stale dispatching -> pending.
        if "SET status = 'pending'" in query and "status = 'dispatching'" in query:
            touched = 0
            for row in self.rows.values():
                if row["status"] == "dispatching" and row["updated_at"] <= params[0]:
                    row["status"] = "pending"
                    touched += 1
            return _Cursor(touched)

        if "SET status = 'dispatched'" in query:
            row = self.rows.get(params[2])
            if row is not None:
                row["status"] = "dispatched"
                row["message_id"] = params[0]
                row["updated_at"] = params[1]
            return _Cursor(1)

        if "SET status = 'failed'" in query:
            row = self.rows.get(params[1])
            if row is not None:
                row["status"] = "failed"
                row["updated_at"] = params[0]
            return _Cursor(1)

        return _Cursor(1)


class _Messaging:
    def __init__(self):
        self.sent = []

    def send_message(self, **kwargs):
        self.sent.append(kwargs)
        return SimpleNamespace(id=4000 + len(self.sent))


def _servers():
    return SimpleNamespace(
        get_channel=lambda channel_id, user_id: object(),
        is_timed_out=lambda user_id, server_id: False,
        get_permissions=lambda user_id, server_id, channel_id: {"messages.send": True},
    )


@pytest.mark.messaging
class TestScheduledDispatchAtomicClaim:
    def test_claim_is_single_winner_across_nodes(self):
        """Two nodes reading one pending row: exactly one claim succeeds."""
        db = _SharedDB([_due_row()])
        node_a = ScheduledMessageService(db)
        node_b = ScheduledMessageService(db)

        # Check phase: both nodes see the same pending due row.
        assert len(node_a.get_due_messages()) == 1
        assert len(node_b.get_due_messages()) == 1

        # Act phase: the atomic claim elects one sender, not both.
        assert node_a._claim_for_dispatch(SCHEDULED_ID) is True
        assert node_b._claim_for_dispatch(SCHEDULED_ID) is False
        assert db.rows[SCHEDULED_ID]["status"] == "dispatching"

    def test_two_nodes_post_due_message_only_once(self, monkeypatch):
        """End-to-end: two nodes dispatch one due row; only one message is sent."""
        monkeypatch.setattr(api, "get_servers", _servers)
        db = _SharedDB([_due_row()])
        messaging_a = _Messaging()
        messaging_b = _Messaging()

        node_a = ScheduledMessageService(db)
        node_b = ScheduledMessageService(db)
        results_a = node_a.dispatch_due_messages(messaging_a)
        results_b = node_b.dispatch_due_messages(messaging_b)

        assert len(messaging_a.sent) + len(messaging_b.sent) == 1
        assert [result["status"] for result in results_a + results_b] == ["dispatched"]
        assert db.rows[SCHEDULED_ID]["status"] == "dispatched"
        assert db.rows[SCHEDULED_ID]["message_id"] == 4001

    def test_unknown_rowcount_fails_closed(self):
        """A driver without rowcount must not claim (would let every node post)."""

        class _NoRowCountDB(_SharedDB):
            def execute(self, query, params=(), auto_commit=True):
                class _NoCountCursor:
                    rowcount = None

                return _NoCountCursor()

        node = ScheduledMessageService(_NoRowCountDB([_due_row()]))

        assert node._claim_for_dispatch(SCHEDULED_ID) is False
