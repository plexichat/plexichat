"""Stale-authority regression for webhook signing-key rotation.

``WebhookManager.rotate_signing_key`` checks ``webhooks.manage`` before it
acquires the per-webhook signature lock, then swaps the signing key inside
that lock. Role updates invalidate every permission cache tier on advisory
namespaces disjoint from the signature lock, so a concurrent revocation can
land in the check->lock gap. Before the fix the single early verdict let a
de-authorized actor rotate the signing key; after the fix the verdict is
re-derived under the held lock and the rotation is denied. The trailing
"unchanged" test guards against over-hardening.
"""

import pytest

from src.core.webhooks.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

_GRANTED = {
    "server.manage": True,
    "roles.manage": True,
    "channels.manage": True,
    "channels.view": True,
    "webhooks.manage": True,
    "messages.read": True,
    "messages.send": True,
}
_REVOKED = dict(_GRANTED, **{"webhooks.manage": False})


def _manager_for(webhooks):
    """Return the manager instance that runs the database work."""
    getter = getattr(webhooks, "_get_manager", None)
    return getter() if callable(getter) else webhooks


def _setup(setup):
    servers = setup["servers"]
    owner = setup["owner"]
    actor = setup["member"]
    server = setup["server"]
    roles = servers.get_roles(owner.id, server.id)
    default_role = [r for r in roles if r.is_default][0]
    servers.update_role(
        user_id=owner.id,
        role_id=default_role.id,
        permissions=dict(_GRANTED),
    )
    return owner, actor, default_role


def _revoke_in_gap(servers, owner, actor, role, remaining):
    """Revoke ``webhooks.manage`` after the first (early) verdict.

    The first call must be a genuine allow and is returned unchanged; the
    revocation goes through the real ``update_role`` path, which invalidates
    every permission cache tier (including ``has_perm:*``), so an authoritative
    under-lock re-check observes the revoked state. Nested ``roles.manage``
    checks raised by ``update_role`` pass through untouched because they are
    neither ``webhooks.manage`` nor keyed to the actor.
    """
    real_has = servers.has_permission
    calls = {"n": 0}

    def racing_has(user_id, server_id, permission, channel_id=None):
        if permission == "webhooks.manage" and int(user_id) == int(actor.id):
            calls["n"] += 1
            if calls["n"] == 1:
                result = real_has(user_id, server_id, permission, channel_id)
                servers.update_role(
                    user_id=owner.id,
                    role_id=role.id,
                    permissions=dict(remaining),
                )
                return result
        return real_has(user_id, server_id, permission, channel_id)

    servers.has_permission = racing_has
    return real_has, calls


def _public_key(setup):
    row = setup["db"].fetch_one(
        "SELECT signing_key_public FROM webhook_webhooks WHERE id = ?",
        (setup["webhook"].id,),
    )
    return bytes(row["signing_key_public"])


def test_rotation_denied_when_manage_revoked_in_gap(webhook_with_token):
    setup = webhook_with_token
    owner, actor, role = _setup(setup)
    servers = setup["servers"]
    manager = _manager_for(setup["webhooks"])
    server_id = setup["server"].id

    assert servers.has_permission(actor.id, server_id, "webhooks.manage") is True
    before = _public_key(setup)

    real_has, calls = _revoke_in_gap(servers, owner, actor, role, _REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            manager.rotate_signing_key(setup["webhook"].id, actor.id)
        # Non-vacuous: the fix must actually re-run the gate under the lock.
        assert calls["n"] >= 2, "webhooks.manage was never re-checked under the lock"
    finally:
        servers.has_permission = real_has

    assert _public_key(setup) == before, "signing key rotated with revoked authority"


def test_rotation_allowed_when_manage_unchanged(webhook_with_token):
    setup = webhook_with_token
    _owner, actor, _role = _setup(setup)
    manager = _manager_for(setup["webhooks"])
    new_key = manager.rotate_signing_key(setup["webhook"].id, actor.id)
    assert len(bytes(new_key)) == 32
