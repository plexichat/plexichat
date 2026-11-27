"""Queued webhook deliveries must re-check the creator's LIVE server access.

The retry row captures only a stale ``webhook_id`` at enqueue time. The
scheduled delivery job re-authorizes the owner's account and re-reads the
channel/server rows, but the webhook's AUDIENCE -- the creator's membership in
the target server, which ``_check_manage_webhooks_permission`` requires at
creation -- is never re-read. Kick/leave/ban deletes the ``srv_members`` row
and its role grants without cascading to the webhook or its queued retry
rows, so a queued payload carrying private event data keeps being POSTed to
the former member's endpoint after they lost access to the server. These
tests pin a fail-closed, delivery-boundary audience re-check.
"""

import uuid

import pytest

from src.core.webhooks.delivery import filter_authorized_deliveries

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _record(webhook_id):
    return {"id": 991, "webhook_id": webhook_id, "event_type": "message.created"}


@pytest.fixture
def member_webhook(base_server_setup):
    """Webhook minted by a non-owner member granted webhooks.manage."""
    setup = base_server_setup
    role = setup["servers"].create_role(
        setup["owner"].id,
        setup["server"].id,
        f"webhook-admin-{uuid.uuid4().hex[:6]}",
        permissions={"webhooks.manage": True},
    )
    setup["servers"].assign_role(
        setup["owner"].id, setup["server"].id, setup["member"].id, role.id
    )
    assert (
        setup["servers"].get_permissions(setup["member"].id, setup["server"].id).get(
            "webhooks.manage"
        )
        is True
    )
    setup["webhook"] = setup["webhooks"].create_webhook(
        user_id=setup["member"].id,
        channel_id=setup["channel"].id,
        name=f"member-hook-{uuid.uuid4().hex[:6]}",
    )
    return setup


def test_queued_delivery_suppressed_after_creator_removed_from_server(member_webhook):
    setup = member_webhook
    db = setup["db"]
    record = _record(setup["webhook"].id)
    assert filter_authorized_deliveries(db, [record]) == [record], (
        "precondition: a live creator with webhooks.manage must deliver"
    )
    assert (
        setup["servers"].remove_member(setup["member"].id, setup["server"].id) is True
    )
    assert filter_authorized_deliveries(db, [record]) == [], (
        "queued webhook payload was authorized after the creator lost "
        "access to the server"
    )


def test_queued_delivery_kept_for_live_creator(member_webhook):
    """Non-vacuity: an unchanged live creator audience still delivers."""
    setup = member_webhook
    record = _record(setup["webhook"].id)
    assert filter_authorized_deliveries(setup["db"], [record]) == [record]


def test_queued_delivery_fails_closed_on_membership_lookup_error(member_webhook):
    setup = member_webhook
    original = setup["db"].fetch_one

    class _DB:
        def fetch_one(self, sql, params=None, **kwargs):
            if "srv_members" in sql:
                raise RuntimeError("membership authority unavailable")
            return original(sql, params, **kwargs)

    assert filter_authorized_deliveries(_DB(), [_record(setup["webhook"].id)]) == []
