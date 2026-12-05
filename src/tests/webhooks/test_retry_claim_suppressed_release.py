"""Regression: a claimed delivery suppressed by live-owner re-authorization
must be released, not abandoned in ``delivering``.

``process_due_retries(require_live_owner=True)`` claims the due batch
atomically, then drops rows whose owner/channel/server is no longer
authorized. Those rows were claimed but never POSTed, yet nothing resolved
them: they stayed ``delivering`` with an unchanged ``next_retry_at``, so
the next worker re-claimed the same row once the lease lapsed,
re-suppressed it, and handed a stuck row the oldest-first claim slot on
every cycle ahead of deliverable rows -- forever. The claim must instead
be released (rescheduled, no delivery attempt consumed, stale owner
fenced out) so suppression is a resolution, not a lease-expiry loop.
"""

import pytest

from src.core.webhooks.delivery import process_due_retries
from src.core.webhooks.retry import WebhookRetryQueue

pytestmark = pytest.mark.unit


class _CountingDeliverer:
    def __init__(self):
        self.records = []

    def deliver(self, record):
        self.records.append(record)
        return 200


def _row(db, retry_id):
    return dict(
        db.fetch_one(
            "SELECT status, claimed_by, lease_expires_at, next_retry_at, "
            "attempt_count FROM webhook_retry_queue WHERE id = ?",
            (retry_id,),
        )
    )


def test_suppressed_claim_is_released_not_left_delivering(db):
    queue = WebhookRetryQueue(db)
    # Nonexistent webhook id: live-owner filtering suppresses the row.
    queued = queue.enqueue(
        webhook_id=987654321,
        event_type="message.created",
        payload={"content": "suppressed payload"},
        endpoint_url="https://example.com/hook",
    )
    rid = queued["id"]
    before = _row(db, rid)

    deliverer = _CountingDeliverer()
    stats = process_due_retries(queue, deliverer, require_live_owner=True)

    assert deliverer.records == []
    assert stats["processed"] == 0
    row = _row(db, rid)
    # Resolved, not abandoned in 'delivering' under this worker's token.
    assert row["status"] == "retrying"
    assert row["claimed_by"] != queue._owner_id
    assert row["lease_expires_at"] is None
    # Rescheduled one lease window out, with no delivery attempt consumed.
    # (Real clock: allow the milliseconds between enqueue and release.)
    assert before["next_retry_at"] < row["next_retry_at"]
    assert row["next_retry_at"] <= before["next_retry_at"] + queue.CLAIM_LEASE_MS + 1000
    assert row["attempt_count"] == 0


def test_released_row_is_not_reclaimable_until_due_and_stale_ack_is_fenced(db):
    queue = WebhookRetryQueue(db)
    queued = queue.enqueue(
        webhook_id=987654321,
        event_type="message.created",
        payload={"content": "suppressed payload"},
        endpoint_url="https://example.com/hook",
    )
    rid = queued["id"]
    process_due_retries(queue, _CountingDeliverer(), require_live_owner=True)

    # A sibling worker cannot immediately re-claim the released row: it is
    # retrying with a future next_retry_at, not a lapsed 'delivering' lease.
    sibling = WebhookRetryQueue(db)
    assert sibling.get_pending_retries(limit=10) == []

    # The releasing worker can no longer ack the row it let go: its token
    # was discarded on release, so a stale completion cannot resolve it.
    assert queue.mark_success(rid, 200) is False
    assert _row(db, rid)["status"] == "retrying"

    # Once due again, a sibling re-claims and re-suppresses it -- and the
    # second cycle also resolves the claim instead of looping.
    due_at = _row(db, rid)["next_retry_at"]
    sibling._get_timestamp = lambda: due_at + 1
    deliverer = _CountingDeliverer()
    stats = process_due_retries(sibling, deliverer, require_live_owner=True)

    assert deliverer.records == []
    assert stats["processed"] == 0
    row = _row(db, rid)
    assert row["status"] == "retrying"
    assert row["claimed_by"] != sibling._owner_id
    assert row["next_retry_at"] == due_at + 1 + sibling.CLAIM_LEASE_MS
    assert row["attempt_count"] == 0
