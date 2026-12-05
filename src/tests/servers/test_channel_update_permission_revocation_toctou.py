"""Channel-settings updates must re-check ``channels.manage`` before the write.

``update_channel`` gates on ``require_permission(..., "channels.manage")``
exactly once, before any transaction. That verdict is resolved from cached
role/permission state (``perms:*`` plus the per-instance query cache). A peer
revoking the grant with ``update_role`` -- which takes the shared 142 -> 143
per-server advisory locks -- in the check->write gap leaves the stale allow in
place, so the ``srv_channels`` UPDATE commits with revoked authority.

``update_server`` already closes the same class of gap for ``server.manage`` by
re-running the gate under the per-server advisory lock immediately before the
write. These tests require the channel-settings write to do the same, and guard
against over-hardening with the unchanged/owner paths.
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Channel update TOCTOU server")
    server_manager.add_member(server.id, actor.id)
    role = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Channel manager",
        permissions={
            "administrator": False,
            "channels.view": True,
            "channels.manage": True,
        },
    )
    server_manager.assign_role(owner.id, server.id, actor.id, role.id)
    channel = server_manager.create_channel(owner.id, server.id, "general")
    return server, owner, actor, role, channel


def _revoke_in_gap(server_manager, owner, role):
    """Revoke ``channels.manage`` through the real path after the first gate."""
    real_require = server_manager.require_permission
    calls = {"n": 0}

    def racing_require(user_id, server_id, perm, channel_id=None):
        if perm == "channels.manage":
            calls["n"] += 1
            if calls["n"] == 1:
                result = real_require(user_id, server_id, perm, channel_id)
                server_manager.update_role(
                    user_id=owner.id,
                    role_id=role.id,
                    permissions={
                        "administrator": False,
                        "channels.view": True,
                        "channels.manage": False,
                    },
                )
                return result
        return real_require(user_id, server_id, perm, channel_id)

    server_manager.require_permission = racing_require
    return real_require, calls


def test_update_channel_denied_when_permission_revoked_in_gap(
    server_manager, two_users
):
    server, owner, actor, role, channel = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "channels.manage") is True

    real_require, calls = _revoke_in_gap(server_manager, owner, role)
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.update_channel(actor.id, channel.id, name="Hijacked")
        assert calls["n"] >= 2, "channels.manage was never re-checked before the write"
    finally:
        server_manager.require_permission = real_require

    row = server_manager._db.fetch_one(
        "SELECT name FROM srv_channels WHERE id = ?", (channel.id,)
    )
    assert row["name"] == "general"


def test_update_channel_allowed_when_permission_unchanged(server_manager, two_users):
    server, _owner, actor, _role, channel = _setup(server_manager, two_users)
    updated = server_manager.update_channel(
        actor.id, channel.id, name="renamed-by-actor"
    )
    assert updated.name == "renamed-by-actor"
    row = server_manager._db.fetch_one(
        "SELECT name FROM srv_channels WHERE id = ?", (channel.id,)
    )
    assert row["name"] == "renamed-by-actor"
