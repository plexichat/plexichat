"""Stale-authority regression for invite creation.

``create_invite`` gates on ``require_permission(..., "invites.create", ...)``
BEFORE it opens the write transaction (advisory xact locks 1/2 on PostgreSQL,
a write transaction on SQLite). Role updates take advisory namespaces
141/142/143, so a concurrent permission revocation can land in the
check->write gap. Before the fix the single check let the guarded INSERT run
with revoked authority; after the fix the verdict is re-derived under the
held transaction and the mint is denied. These tests inject that revocation
in the gap and assert the write no longer happens. The trailing "unchanged"
test guards against over-hardening.
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError


_GRANTED = {
    "administrator": False,
    "channels.view": True,
    "messages.read": True,
    "messages.send": True,
    "invites.create": True,
}
_REVOKED = dict(_GRANTED, **{"invites.create": False})


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Invite authority TOCTOU")
    server_manager.add_member(server.id, actor.id)
    # The default role is the actor's live grant source (same as the existing
    # invite-permission test); revoke on it below so no second role keeps the
    # verdict alive.
    roles = server_manager.get_roles(owner.id, server.id)
    default_role = [r for r in roles if r.is_default][0]
    server_manager.update_role(
        user_id=owner.id,
        role_id=default_role.id,
        permissions=dict(_GRANTED),
    )
    channel = server_manager.create_channel(
        owner.id, server.id, "general", channel_type=server_manager.ChannelType.TEXT
    )
    return server, owner, actor, default_role, channel


def _revoke_in_gap(server_manager, owner, role, remaining):
    """Revoke ``invites.create`` after the first (early) verdict.

    The first call must be a genuine allow; the revocation goes through the
    real ``update_role`` path, which invalidates every permission cache tier,
    so the authoritative under-lock re-check observes the revoked state.
    Nested ``roles.manage`` checks from ``update_role`` pass through untouched.
    """
    real_require = server_manager.require_permission
    calls = {"n": 0}

    def racing_require(user_id, server_id, perm, channel_id=None):
        if perm == "invites.create":
            calls["n"] += 1
            if calls["n"] == 1:
                result = real_require(user_id, server_id, perm, channel_id)
                server_manager.update_role(
                    user_id=owner.id,
                    role_id=role.id,
                    permissions=dict(remaining),
                )
                return result
        return real_require(user_id, server_id, perm, channel_id)

    server_manager.require_permission = racing_require
    return real_require, calls


def test_invite_create_denied_when_permission_revoked_in_gap(
    server_manager, two_users
):
    server, owner, actor, role, channel = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "invites.create") is True

    real_require, calls = _revoke_in_gap(server_manager, owner, role, _REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.create_invite(actor.id, channel.id)
        # Non-vacuous: the fix must actually re-run the gate under the lock.
        assert calls["n"] >= 2, "invites.create was never re-checked before the write"
    finally:
        server_manager.require_permission = real_require

    row = server_manager._db.fetch_one(
        "SELECT 1 FROM srv_invites WHERE inviter_id = ?", (actor.id,)
    )
    assert row is None, "an invite was minted with revoked authority"


def test_invite_create_allowed_when_permission_unchanged(server_manager, two_users):
    server, _owner, actor, _role, channel = _setup(server_manager, two_users)
    invite = server_manager.create_invite(actor.id, channel.id)
    assert invite is not None
    assert invite.channel_id == channel.id
