"""Repro: stale webhook ack can resurrect a row another worker completed."""

from src.core.webhooks.retry import WebhookRetryQueue


class _Clock:
    def __init__(self, t=1_000_000):
        self.t = t

    def __call__(self):
        return self.t


def test_stale_failure_resurrects_completed_delivery(db):
    q = WebhookRetryQueue(db)
    now = _Clock()
    q._get_timestamp = now
    q.enqueue(1, "message.created", {"x": 1}, "https://example.com/hook")

    # Worker A claims the due row.
    claimed_a = q.get_pending_retries()
    assert len(claimed_a) == 1
    rid = claimed_a[0]["id"]

    # A's lease expires; worker B reclaims and completes delivery successfully.
    now.t += q.CLAIM_LEASE_MS + 1
    claimed_b = q.get_pending_retries()
    assert len(claimed_b) == 1
    assert q.mark_success(rid, 200) is True
    row = db.fetch_one(
        "SELECT status, claimed_by FROM webhook_retry_queue WHERE id = ?", (rid,)
    )
    assert row["status"] == "delivered", row

    # A's late failure ack arrives after B completed. It must NOT resurrect
    # the delivered row back into the retry queue (cross-worker duplicate).
    a = WebhookRetryQueue(db)
    a._get_timestamp = now
    a.mark_failure(rid, 500, "late")
    row = db.fetch_one(
        "SELECT status, claimed_by FROM webhook_retry_queue WHERE id = ?", (rid,)
    )
    assert row["status"] == "delivered", (
        f"stale worker resurrected a completed delivery: status={row['status']}"
    )
