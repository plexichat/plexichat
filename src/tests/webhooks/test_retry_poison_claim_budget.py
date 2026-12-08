"""Regression: a delivery that keeps outliving its claim lease must dead-letter.

``get_pending_retries`` re-claims rows whose worker lease expired. That
re-claim used to be free: ``attempt_count`` only advanced when a worker
managed to write a failure ack, so a poison delivery that crashed or hung its
worker on every attempt was re-claimed forever and never reached the
dead-letter queue. Each expired-lease re-claim now consumes one attempt, and
a row that exhausts its budget while unobserved is moved to ``dead_letter``
instead of being handed to yet another doomed delivery.

The queue runs against the real ``webhook_retry_queue`` table and a manual
clock, so no sleeps and no HTTP are involved.
"""

import pytest

from src.core.webhooks.retry import WebhookRetryQueue

pytestmark = pytest.mark.unit


class _Clock:
    def __init__(self, t: int = 1_000_000):
        self.t = t

    def __call__(self) -> int:
        return self.t


def _queue_with_clock(db):
    queue = WebhookRetryQueue(db)
    clock = _Clock()
    queue._get_timestamp = clock
    return queue, clock


def _enqueue(queue) -> int:
    record = queue.enqueue(
        webhook_id=1,
        event_type="message.created",
        payload={"x": 1},
        endpoint_url="https://example.com/hook",
    )
    return record["id"]


def test_poison_delivery_is_dead_lettered_after_repeated_worker_death(db):
    queue, clock = _queue_with_clock(db)
    retry_id = _enqueue(queue)

    claims = 0
    # Every cycle: a worker claims the row and dies before acking it. A
    # bounded loop keeps the pre-fix behaviour (an endless re-claim) from
    # hanging the test.
    for _ in range(WebhookRetryQueue.MAX_RETRIES + 3):
        claimed = queue.get_pending_retries()
        if not claimed:
            break
        assert [row["id"] for row in claimed] == [retry_id]
        claims += 1
        clock.t += queue.CLAIM_LEASE_MS + 1
    else:  # pragma: no cover - only the unfixed code takes this branch
        pytest.fail(
            "poison delivery is still re-claimable after "
            f"{claims} claim leases; it can never reach the dead-letter queue"
        )

    assert claims == WebhookRetryQueue.MAX_RETRIES
    row = db.fetch_one(
        "SELECT status, attempt_count, claimed_by, lease_expires_at "
        "FROM webhook_retry_queue WHERE id = ?",
        (retry_id,),
    )
    assert row["status"] == "dead_letter"
    assert row["attempt_count"] >= WebhookRetryQueue.MAX_RETRIES
    assert row["claimed_by"] is None
    assert row["lease_expires_at"] is None
    # A resolved row is no longer claimable.
    assert queue.get_pending_retries() == []


def test_first_claim_does_not_consume_an_attempt(db):
    """Only a re-claim of an expired lease is an attempt; a fresh claim is free."""
    queue, _clock = _queue_with_clock(db)
    retry_id = _enqueue(queue)

    claimed = queue.get_pending_retries()
    assert [row["id"] for row in claimed] == [retry_id]
    assert claimed[0]["attempt_count"] == 0

    row = db.fetch_one(
        "SELECT status, attempt_count FROM webhook_retry_queue WHERE id = ?",
        (retry_id,),
    )
    assert row["status"] == "delivering"
    assert row["attempt_count"] == 0


def test_single_reclaim_costs_one_attempt_and_still_delivers(db):
    """One dead worker is not a poison job: the row stays deliverable."""
    queue, clock = _queue_with_clock(db)
    retry_id = _enqueue(queue)

    assert [row["id"] for row in queue.get_pending_retries()] == [retry_id]
    clock.t += queue.CLAIM_LEASE_MS + 1

    reclaimed = queue.get_pending_retries()
    assert [row["id"] for row in reclaimed] == [retry_id]
    assert reclaimed[0]["attempt_count"] == 1
    assert queue.mark_success(retry_id, 200) is True

    row = db.fetch_one(
        "SELECT status, attempt_count FROM webhook_retry_queue WHERE id = ?",
        (retry_id,),
    )
    assert row["status"] == "delivered"
