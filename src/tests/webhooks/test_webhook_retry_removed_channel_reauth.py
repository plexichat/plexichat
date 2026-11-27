"""Queued webhook deliveries must re-check the target channel LIVE at delivery.

The retry row captures only a stale ``webhook_id`` at enqueue time. The
scheduled delivery job re-authorizes the webhook owner at execution time, but
the webhook's channel is also stale authority: channel deletion removes the
``srv_channels`` row (or soft-deletes it) without cascading to webhook rows or
to queued retry rows. Without a live channel check the queued payload keeps
being POSTed to its endpoint after the channel was removed. These tests pin a
fail-closed delivery-boundary re-check.
"""

import pytest

from src.core.webhooks.delivery import filter_authorized_deliveries

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _record(webhook_id):
    return {
        "id": 991,
        "webhook_id": webhook_id,
        "event_type": "message.created",
    }


def test_queued_delivery_suppressed_after_channel_removed(webhook_with_token):
    setup = webhook_with_token
    db = setup["db"]
    db.execute(
        "DELETE FROM srv_channels WHERE id = ?", (setup["webhook"].channel_id,)
    )
    assert filter_authorized_deliveries(db, [_record(setup["webhook"].id)]) == [], (
        "queued webhook payload was authorized after its channel was removed"
    )


def test_queued_delivery_suppressed_after_channel_soft_deleted(webhook_with_token):
    setup = webhook_with_token
    db = setup["db"]
    db.execute(
        "UPDATE srv_channels SET deleted = 1 WHERE id = ?",
        (setup["webhook"].channel_id,),
    )
    assert filter_authorized_deliveries(db, [_record(setup["webhook"].id)]) == []


def test_queued_delivery_kept_for_live_channel(webhook_with_token):
    """Non-vacuity: an unchanged live channel still delivers."""
    setup = webhook_with_token
    record = _record(setup["webhook"].id)
    assert filter_authorized_deliveries(setup["db"], [record]) == [record]


def test_queued_delivery_fails_closed_on_lookup_error(webhook_with_token):
    setup = webhook_with_token

    class _RaisingDB:
        def fetch_one(self, *args, **kwargs):
            raise RuntimeError("channel authority unavailable")

    assert filter_authorized_deliveries(
        _RaisingDB(), [_record(setup["webhook"].id)]
    ) == []
