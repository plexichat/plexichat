"""A claimed scheduled message must always be resolved, even without a message id.

Every API/worker node runs the scheduled-message dispatcher against one shared
database. ``dispatch_due_messages`` claims a due row with a conditional UPDATE
before sending it. The send path then only called ``mark_dispatched`` when the
returned message carried an ``id``: a transport that accepted the content but
returned no id (or a mapping without ``.id``) left the row in 'dispatching'.
After ``DISPATCH_LEASE_MS`` a sibling node reclaims it as 'pending' and posts the
same content a second time. This is the same "every claimed record must be
resolved" invariant the webhook retry queue documents.

These tests use one shared stateful DB stub and assert scalar/attribute
outcomes only -- no sleeps, no timing assertions.
"""

from types import SimpleNamespace

import pytest

from src.core.messaging.services.scheduled import ScheduledMessageService

SCHEDULED_ID = 999


def _row():
    return {
        "id": SCHEDULED_ID,
        "conversation_id": 4242,
        "author_id": 7,
        "content": "queued once, must be posted once",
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


class _QueueDB:
    """Stateful DB stub for the due scan, claim, reclaim and completion CAS."""

    def __init__(self, rows):
        self.rows = {row["id"]: dict(row) for row in rows}
        self.now = 1_000_000

    def fetch_all(self, query, params=()):
        if "FROM msg_scheduled" not in query:
            return []
        if "UNION ALL" in query:
            # Two bounded status arms + the outer merge cap:
            # (pending: now, cursor, batch) (retry: max, now, now, cursor,
            # batch) (outer: batch)
            (
                now,
                cursor,
                _arm_batch,
                max_attempts,
                retry_cutoff,
                scheduled_cutoff,
                _cursor,
                _retry_batch,
                batch,
            ) = params
        else:
            max_attempts, now, scheduled_cutoff, cursor, batch = params
            retry_cutoff = now
        eligible = [
            row
            for row in self.rows.values()
            if (
                row["status"] == "pending"
                or (
                    row["status"] == "failed"
                    and row["attempts"] < max_attempts
                    and row["next_retry_at"] is not None
                    and row["next_retry_at"] <= retry_cutoff
                )
            )
            and row["scheduled_at"] <= scheduled_cutoff
            and row["id"] > cursor
        ]
        eligible.sort(key=lambda r: (r["scheduled_at"], r["id"]))
        return [dict(row) for row in eligible[:batch]]

    def fetch_one(self, query, params=()):
        return None

    def execute(self, query, params=(), auto_commit=True):
        text = " ".join(query.split())
        row = self.rows[SCHEDULED_ID]

        if "SET status = 'pending'" in text and "status = 'dispatching'" in text:
            cutoff = params[0]
            if row["status"] == "dispatching" and row["updated_at"] <= cutoff:
                row["status"] = "pending"
                return _Cursor(1)
            return _Cursor(0)

        if "SET status = 'dispatching'" in text:
            now, _row_id, max_attempts, retry_cutoff = params
            eligible = row["status"] == "pending" or (
                row["status"] == "failed"
                and row["attempts"] < max_attempts
                and row["next_retry_at"] is not None
                and row["next_retry_at"] <= retry_cutoff
            )
            if eligible:
                row["status"] = "dispatching"
                row["updated_at"] = now
                return _Cursor(1)
            return _Cursor(0)

        if "SET status = 'dispatched'" in text:
            stamp = params[3] if len(params) >= 4 else None
            if row["status"] == "dispatching" and (
                stamp is None or row["updated_at"] == stamp
            ):
                row["status"] = "dispatched"
                row["message_id"] = params[0]
                row["updated_at"] = params[1]
                return _Cursor(1)
            return _Cursor(0)

        if "SET status = 'failed'" in text:
            stamp = params[4] if len(params) >= 5 else None
            if row["status"] == "dispatching" and (
                stamp is None or row["updated_at"] == stamp
            ):
                row["status"] = "failed"
                row["attempts"] = params[0]
                row["next_retry_at"] = params[1]
                row["updated_at"] = params[2]
                return _Cursor(1)
            return _Cursor(0)

        return _Cursor(1)


class _IdlessMessaging:
    """Accepts the send but returns a message object without an id."""

    def __init__(self):
        self.sent = 0

    def send_message(self, **kwargs):
        self.sent += 1
        return SimpleNamespace(content=kwargs.get("content"))


class _NoMessageMessaging:
    """Violates the send contract by returning no message at all."""

    def __init__(self):
        self.sent = 0

    def send_message(self, **kwargs):
        self.sent += 1
        return None


def _service(db):
    svc = ScheduledMessageService(db)
    svc._get_timestamp = lambda: db.now
    # Authority gates are covered by their own suites; this stub isolates the
    # claim lifecycle.
    svc._assert_channel_post_access = lambda *args: None
    svc._assert_author_active = lambda *args: None
    return svc


@pytest.mark.messaging
class TestScheduledDispatchClaimResolution:
    def test_idless_send_resolves_claim_and_is_not_reposted(self):
        """A send without a message id must not leave the row re-claimable."""
        db = _QueueDB([_row()])
        svc = _service(db)
        messaging = _IdlessMessaging()

        svc.dispatch_due_messages(messaging)
        assert db.rows[SCHEDULED_ID]["status"] == "dispatched"
        assert db.rows[SCHEDULED_ID]["message_id"] is None

        # Past the lease a sibling node would reclaim an unresolved row and
        # post the same content again.
        db.now += svc.DISPATCH_LEASE_MS + 1
        svc.dispatch_due_messages(messaging)
        assert messaging.sent == 1

    def test_missing_message_is_a_backed_off_failure_not_a_stuck_claim(self):
        """No message returned means failure with backoff, never 'dispatching'."""
        db = _QueueDB([_row()])
        svc = _service(db)
        messaging = _NoMessageMessaging()

        svc.dispatch_due_messages(messaging)

        row = db.rows[SCHEDULED_ID]
        assert messaging.sent == 1
        assert row["status"] == "failed"
        assert row["attempts"] == 1
        assert row["next_retry_at"] == db.now + svc.RETRY_BASE_DELAY_MS
