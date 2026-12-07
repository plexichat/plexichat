"""Stale-authority regression for webhook token regeneration.

``WebhookManager.regenerate_token`` mints a fresh bearer credential after
checking ``webhooks.manage``. Role changes can revoke that grant between the
check and the ``UPDATE webhook_webhooks SET token_hash = ...``, so a
de-authorized actor could still rotate the token and walk away with a working
credential (the old one is invalidated by the same write).

The fix re-derives the permission verdict under the per-webhook lock that also
guards signing-key rotation, immediately before the hash write. These tests
model the revocation landing in the check->write gap through the real
``update_role`` path, whose cache invalidation makes the second verdict read
the revoked state.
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
    every permission cache tier so an authoritative re-check observes it.
    Nested ``roles.manage`` checks raised by ``update_role`` pass through
    untouched because they are neither ``webhooks.manage`` nor keyed to the
    actor.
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


def test_regenerate_denied_when_manage_revoked_in_gap(webhook_with_token):
    setup = webhook_with_token
    owner, actor, role = _setup(setup)
    servers = setup["servers"]
    manager = _manager_for(setup["webhooks"])
    server_id = setup["server"].id
    webhook_id = setup["webhook"].id
    old_token = setup["token"]

    assert servers.has_permission(actor.id, server_id, "webhooks.manage") is True

    real_has, calls = _revoke_in_gap(servers, owner, actor, role, _REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            manager.regenerate_token(actor.id, webhook_id)
        # Non-vacuous: the fix must actually re-run the gate before writing.
        assert calls["n"] >= 2, "webhooks.manage was never re-checked before rotation"
    finally:
        servers.has_permission = real_has

    # The denied rotation must not have invalidated the existing credential.
    still_valid = setup["webhooks"].get_webhook_by_token(old_token)
    assert still_valid is not None and int(still_valid.id) == int(webhook_id)


def test_regenerate_allowed_when_manage_unchanged(webhook_with_token):
    setup = webhook_with_token
    _owner, actor, _role = _setup(setup)
    manager = _manager_for(setup["webhooks"])

    rotated = manager.regenerate_token(actor.id, setup["webhook"].id)
    assert rotated.token
    assert rotated.token != setup["token"]
