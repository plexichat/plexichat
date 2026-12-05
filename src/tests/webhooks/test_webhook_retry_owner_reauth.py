"""Async webhook retry delivery must re-authorize the webhook owner at run time.

``WebhookDeliveryJob`` drains queued deliveries from ``webhook_retry_queue``.
Each row carries a stale ``webhook_id`` captured at enqueue time together with
an endpoint URL and a signed payload. The synchronous webhook execution path
re-reads the owner's live state on every call (``verify_webhook_owner_active``),
but the background delivery job trusted the stale row and POSTed the payload
even after the owner was locked/suspended or the webhook was deleted. This
test drives the real scheduled job and fails while a queued row is delivered
for an owner who is no longer entitled to use it.
"""

import pytest

from src.core.webhooks.delivery import WebhookDeliveryJob
from src.core.webhooks.retry import WebhookRetryQueue

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _CountingDeliverer:
    """Deliverer seam that records every POST the scheduled job attempts."""

    def __init__(self):
        self.webhook_ids = []

    def deliver(self, record):
        self.webhook_ids.append(record.get("webhook_id"))
        return 200


def _deliveries_for(monkeypatch, db, webhook_id):
    """Run one scheduled delivery cycle and return the attempted webhook ids."""
    queue = WebhookRetryQueue(db)
    queued = queue.enqueue(
        webhook_id=webhook_id,
        event_type="message.created",
        payload={"content": "private queued payload"},
        endpoint_url="https://example.com/hook",
    )
    assert queued["id"] > 0
    delivered = _CountingDeliverer()
    monkeypatch.setattr(
        "src.core.webhooks.delivery.WebhookDeliverer", lambda **kwargs: delivered
    )
    job = WebhookDeliveryJob(db, config={"delivery_interval_seconds": 3600})
    stats = job.run_once()
    return delivered.webhook_ids, stats


def test_scheduled_delivery_suppresses_locked_owner(monkeypatch, webhook_with_token):
    setup = webhook_with_token
    db = setup["db"]
    webhook_id = setup["webhook"].id
    # Owner is locked AFTER the delivery was queued; the queued row still
    # carries the enqueue-time webhook id.
    db.execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (setup["owner"].id,)
    )
    attempted, stats = _deliveries_for(monkeypatch, db, webhook_id)
    assert attempted == [], "queued delivery was POSTed for a locked webhook owner"
    assert stats.get("processed", 0) == 0


def test_scheduled_delivery_suppresses_deleted_webhook(monkeypatch, db):
    # No webhook_webhooks row exists for this id; the queued row is stale.
    attempted, stats = _deliveries_for(monkeypatch, db, 987654321)
    assert attempted == [], "queued delivery was POSTed for a deleted webhook"
    assert stats.get("processed", 0) == 0


def test_scheduled_delivery_still_sends_for_active_owner(
    monkeypatch, webhook_with_token
):
    setup = webhook_with_token
    attempted, stats = _deliveries_for(monkeypatch, setup["db"], setup["webhook"].id)
    assert attempted == [setup["webhook"].id]
    assert stats.get("delivered", 0) == 1
