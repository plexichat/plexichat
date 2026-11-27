"""Queued webhook deliveries must re-check the webhook's SERVER at delivery.

The retry row captures only a stale ``webhook_id`` at enqueue time. The
scheduled delivery job re-authorizes the webhook's owner and re-reads the
channel's ``deleted`` flag, but a server deletion is a SEPARATE soft-delete:
``delete_server`` sets ``srv_servers.deleted = 1`` and leaves both the
``srv_channels`` row and the webhook/retry rows untouched. The channel row is
therefore still ``deleted = 0`` at delivery time, so a queued payload carrying
private event data keeps being POSTed after its whole scope was removed.

These tests pin a fail-closed delivery-boundary re-check of the webhook's
server scope: a verified server removal (or an ambiguous raising lookup)
withholds the delivery, while a genuinely live server keeps it.
"""

import pytest

from src.core.webhooks.delivery import filter_authorized_deliveries

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _record(webhook_id):
    return {"id": 991, "webhook_id": webhook_id, "event_type": "message.created"}


def _server_authority_override(db, *, missing=False, raise_error=False):
    """Delegate all reads except the webhook-server scope lookup."""
    original = db.fetch_one

    def _fetch_one(sql, params=None, **kwargs):
        if "srv_servers" in sql:
            if raise_error:
                raise RuntimeError("server authority unavailable")
            if missing:
                return None
        return original(sql, params, **kwargs)

    class _DB:
        def fetch_one(self, sql, params=None, **kwargs):
            return _fetch_one(sql, params, **kwargs)

    return _DB()


def test_queued_delivery_kept_for_live_server(webhook_with_token):
    """Non-vacuity: an unchanged live scope still delivers."""
    setup = webhook_with_token
    record = _record(setup["webhook"].id)
    assert filter_authorized_deliveries(setup["db"], [record]) == [record]


def test_queued_delivery_suppressed_after_server_soft_deleted(webhook_with_token):
    setup = webhook_with_token
    db = setup["db"]
    assert filter_authorized_deliveries(db, [_record(setup["webhook"].id)]) != []

    db.execute(
        "UPDATE srv_servers SET deleted = 1 WHERE id = ?",
        (setup["server"].id,),
    )
    assert filter_authorized_deliveries(db, [_record(setup["webhook"].id)]) == [], (
        "queued webhook payload was authorized after its server was removed"
    )


def test_queued_delivery_kept_when_server_row_absent(webhook_with_token):
    """Legacy rows with no srv_servers row are not a VERIFIED removal."""
    setup = webhook_with_token
    db = _server_authority_override(setup["db"], missing=True)
    record = _record(setup["webhook"].id)
    assert filter_authorized_deliveries(db, [record]) == [record]


def test_queued_delivery_fails_closed_on_server_lookup_error(webhook_with_token):
    setup = webhook_with_token
    db = _server_authority_override(setup["db"], raise_error=True)
    assert filter_authorized_deliveries(db, [_record(setup["webhook"].id)]) == []
