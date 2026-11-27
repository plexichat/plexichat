"""Stale-authority regression for channel permission overrides.

``RoleOverrideMixin.set_channel_override`` computes the ``channels.manage``
gate, the override-target hierarchy decision and the grantability ceiling
BEFORE any transaction/lock, then writes the override row. Role updates
rewrite permission bits under the shared 142 -> 143 advisory locks, so a
revocation can land in the check->write gap and still let a de-authorized
actor write an override. The fix holds those locks across an authoritative
re-derivation of every verdict and the write.
"""

import pytest

import src.core.servers.handlers.roles.overrides as overrides_mod
from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

_EDITOR = {
    "administrator": False,
    "channels.manage": True,
    "channels.view": True,
    "roles.manage": False,
}
_EDITOR_REVOKED = {
    "administrator": False,
    "channels.manage": False,
    "channels.view": True,
    "roles.manage": False,
}
# A truthy permission the stale editor holds but the revoked editor does not.
_ALLOW_REQUEST = {"channels.manage": True}


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Override TOCTOU server")
    server_manager.add_member(server.id, actor.id)
    channel = server_manager.create_channel(
        user_id=owner.id, server_id=server.id, name="overrides"
    )
    # Lower position than the editor role so the early hierarchy gate passes.
    target_role = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Low role",
        permissions={"messages.send": True},
    )
    editor_role = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Channel editor",
        permissions=dict(_EDITOR),
    )
    server_manager.assign_role(owner.id, server.id, actor.id, editor_role.id)
    return server, owner, actor, editor_role, channel, target_role


def _revoke_in_gap(server_manager, owner, editor_role, remaining):
    """Revoke the editor's channels.manage right after the early grantability gate."""
    real = overrides_mod.check_permissions_grantable
    state = {"n": 0}

    def racing(editor_perms, permissions):
        state["n"] += 1
        if state["n"] == 1 and permissions:
            overrides_mod.check_permissions_grantable = real
            try:
                server_manager.update_role(
                    user_id=owner.id,
                    role_id=editor_role.id,
                    permissions=dict(remaining),
                )
            finally:
                overrides_mod.check_permissions_grantable = racing
        return real(editor_perms, permissions)

    overrides_mod.check_permissions_grantable = racing
    return real, state


def test_override_denied_when_manage_revoked_in_gap(server_manager, two_users):
    server, owner, actor, editor_role, channel, target_role = _setup(
        server_manager, two_users
    )
    assert (
        server_manager.has_permission(actor.id, server.id, "channels.manage") is True
    )

    # Count the actor's own channels.manage gate (early + re-derived under lock).
    real_require = server_manager.require_permission
    counts = {"require": 0}

    def counting_require(user_id, server_id, perm, channel_id=None):
        if user_id == actor.id and perm == "channels.manage":
            counts["require"] += 1
        return real_require(user_id, server_id, perm, channel_id)

    server_manager.require_permission = counting_require

    real, _state = _revoke_in_gap(server_manager, owner, editor_role, _EDITOR_REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.set_channel_override(
                user_id=actor.id,
                channel_id=channel.id,
                target_type="role",
                target_id=target_role.id,
                allow=dict(_ALLOW_REQUEST),
            )
        assert counts["require"] >= 2, "authority was never re-derived before the write"
    finally:
        overrides_mod.check_permissions_grantable = real
        server_manager.require_permission = real_require

    assert (
        server_manager.get_channel_override(channel.id, "role", target_role.id) is None
    ), "override was written with revoked authority"


def test_override_allowed_when_manage_unchanged(server_manager, two_users):
    server, owner, actor, _editor_role, channel, target_role = _setup(
        server_manager, two_users
    )
    result = server_manager.set_channel_override(
        user_id=actor.id,
        channel_id=channel.id,
        target_type="role",
        target_id=target_role.id,
        allow={"channels.view": True},
    )
    assert result.allow.get("channels.view") is True
