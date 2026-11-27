"""Stale-authority regression for webhook creation.

``create_webhook`` gates on ``_check_manage_webhooks_permission`` BEFORE it
opens the write transaction (advisory xact lock 130 on PostgreSQL, a write
transaction on SQLite). Role/permission changes (``update_role``) take
advisory namespaces 142/143, which are NOT shared with the webhook quota
lock, so a concurrent permission revocation can land in the check->write gap.
Before the fix the single check let the guarded INSERT mint a webhook with
revoked authority; after the fix the verdict is re-derived under the held
transaction and the mint is denied. The trailing "unchanged" test guards
against over-hardening.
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
        f"webhook-admin-{uuid.uuid4().hex[:6]}",
        permissions={"webhooks.manage": True},
    )
    servers.assign_role(owner.id, server.id, member.id, role.id)
    assert (
        servers.get_permissions(member.id, server.id).get("webhooks.manage") is True
    )
    return setup, role


def _revoke_in_gap(setup, role):
    """Revoke ``webhooks.manage`` after the first (early) verdict.

    The first call must be a genuine allow; the revocation goes through the
    real ``update_role`` path, which invalidates every permission cache tier,
    so the authoritative under-lock re-check observes the revoked state.
    """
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


def test_webhook_create_denied_when_manage_revoked_in_gap(base_server_setup):
    setup, role = _grant_management(base_server_setup)
    mgr = setup["webhooks"]
    member = setup["member"]
    channel = setup["channel"]

    real_check, calls = _revoke_in_gap(setup, role)
    try:
        with pytest.raises(PermissionDeniedError) as exc:
            mgr.create_webhook(
                user_id=member.id,
                channel_id=channel.id,
                name=f"Revoked {uuid.uuid4().hex[:6]}",
            )
        assert exc.value.permission == "webhooks.manage"
        # Non-vacuous: the fix must actually re-run the gate under the lock.
        assert calls["n"] >= 2, (
            "webhooks.manage was never re-checked before the guarded INSERT"
        )
    finally:
        mgr._check_manage_webhooks_permission = real_check

    rows = setup["db"].fetch_all(
        "SELECT id FROM webhook_webhooks WHERE creator_id = ?", (member.id,)
    )
    assert not rows, "a webhook was minted with revoked authority"


def test_webhook_create_allowed_when_manage_unchanged(base_server_setup):
    setup, _role = _grant_management(base_server_setup)
    mgr = setup["webhooks"]
    wh = mgr.create_webhook(
        user_id=setup["member"].id,
        channel_id=setup["channel"].id,
        name=f"Legit {uuid.uuid4().hex[:6]}",
    )
    assert wh is not None
    assert wh.creator_id == setup["member"].id
