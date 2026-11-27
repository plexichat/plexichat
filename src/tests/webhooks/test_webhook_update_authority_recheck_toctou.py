"""Delivery-config updates must re-check ``webhooks.manage`` before the write.

``update_webhook`` computed the ``webhooks.manage`` verdict once, before any
transaction/lock, then rewrote the webhook row (name, channel, and
``require_signed_deliveries``). Role/permission changes (``update_role``) take
advisory namespaces 142/143, which are NOT shared with any lock this path
held, so a revocation in the check->write gap let a de-authorized actor keep
changing a webhook's delivery config. Sibling writes (``create_webhook``,
``rotate_signing_key``) already re-derive the verdict under their locks; these
tests require ``update_webhook`` to do the same and guard against
over-hardening with the unchanged path.
"""

import uuid

import pytest

from src.core.webhooks import PermissionDeniedError

pytestmark = pytest.mark.unit


def _grant_management(base_server_setup):
    setup = base_server_setup
    servers = setup["servers"]
    owner = setup["owner"]
    member = setup["member"]
    server = setup["server"]
    role = servers.create_role(
        owner.id,
        server.id,
        f"webhook-update-admin-{uuid.uuid4().hex[:6]}",
        permissions={"webhooks.manage": True},
    )
    servers.assign_role(owner.id, server.id, member.id, role.id)
    assert (
        servers.get_permissions(member.id, server.id).get("webhooks.manage") is True
    )
    return setup, role


def _revoke_in_gap(setup, role):
    """Revoke ``webhooks.manage`` after the first (early) verdict."""
    mgr = setup["webhooks"]
    owner = setup["owner"]
    member = setup["member"]
    server = setup["server"]
    servers = setup["servers"]
    real_check = mgr._check_manage_webhooks_permission
    calls = {"n": 0}

    def racing_check(user_id, server_id, channel_id=None):
        if int(user_id) == int(member.id):
            calls["n"] += 1
            if calls["n"] == 1:
                result = real_check(user_id, server_id, channel_id)
                assert result is True, "early gate must be a genuine allow"
                servers.update_role(
                    user_id=owner.id,
                    role_id=role.id,
                    permissions={},
                )
                assert (
                    servers.get_permissions(member.id, server.id).get(
                        "webhooks.manage"
                    )
                    is not True
                ), "revocation must take effect before the write"
                return result
        return real_check(user_id, server_id, channel_id)

    mgr._check_manage_webhooks_permission = racing_check
    return real_check, calls


def test_webhook_update_denied_when_manage_revoked_in_gap(base_server_setup):
    setup, role = _grant_management(base_server_setup)
    mgr = setup["webhooks"]
    member = setup["member"]
    channel = setup["channel"]
    wh = mgr.create_webhook(
        user_id=member.id,
        channel_id=channel.id,
        name=f"victim-{uuid.uuid4().hex[:6]}",
    )

    real_check, calls = _revoke_in_gap(setup, role)
    try:
        with pytest.raises(PermissionDeniedError) as exc:
            mgr.update_webhook(
                user_id=member.id,
                webhook_id=wh.id,
                name="Hijacked",
                require_signed_deliveries=True,
            )
        assert exc.value.permission == "webhooks.manage"
        assert calls["n"] >= 2, (
            "webhooks.manage was never re-checked before the write"
        )
    finally:
        mgr._check_manage_webhooks_permission = real_check

    row = setup["db"].fetch_one(
        "SELECT name, require_signed_deliveries FROM webhook_webhooks WHERE id = ?",
        (wh.id,),
    )
    assert row["name"] == wh.name, "delivery config changed with revoked authority"
    assert not row["require_signed_deliveries"]


def test_webhook_update_allowed_when_manage_unchanged(base_server_setup):
    setup, _role = _grant_management(base_server_setup)
    mgr = setup["webhooks"]
    wh = mgr.create_webhook(
        user_id=setup["member"].id,
        channel_id=setup["channel"].id,
        name=f"legit-{uuid.uuid4().hex[:6]}",
    )
    updated = mgr.update_webhook(
        user_id=setup["member"].id,
        webhook_id=wh.id,
        name="renamed-by-actor",
        require_signed_deliveries=True,
    )
    assert updated.name == "renamed-by-actor"
    row = setup["db"].fetch_one(
        "SELECT name, require_signed_deliveries FROM webhook_webhooks WHERE id = ?",
        (wh.id,),
    )
    assert row["name"] == "renamed-by-actor"
    assert row["require_signed_deliveries"]
