"""Stale-authority regression for server role updates.

``RoleCrudMixin.update_role`` computes the ``roles.manage`` gate, the hierarchy
Decision and the grantability ceiling BEFORE it opens the per-server write
transaction and takes the 142 -> 143 advisory locks. A concurrent role update
(which rewrites permission bits under those same locks) can land in the
check->write gap and let a de-authorized editor still rewrite the target role.
The fix re-derives every verdict under the held transaction and fails closed.
"""

import pytest

import src.core.servers.handlers.roles.crud as crud_mod
from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

_EDITOR = {
    "administrator": False,
    "roles.manage": True,
    "channels.manage": True,
}
_EDITOR_REVOKED = {
    "administrator": False,
    "roles.manage": False,
    "channels.manage": True,
}
# A truthy permission the stale editor holds but the revoked editor does not.
_TARGET_REQUEST = {"roles.manage": True}


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Role-update TOCTOU server")
    server_manager.add_member(server.id, actor.id)
    # Lower position than the editor role so the early hierarchy gate passes.
    target = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Target role",
        permissions={"messages.send": True},
    )
    editor_role = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Editor role",
        permissions=dict(_EDITOR),
    )
    server_manager.assign_role(owner.id, server.id, actor.id, editor_role.id)
    return server, owner, actor, editor_role, target


def _revoke_in_gap(server_manager, owner, editor_role, remaining):
    """Revoke the editor's roles.manage right after the early grantability gate.

    ``update_role`` calls ``check_permissions_grantable`` once for the early
    verdict and (after the fix) once more under the held transaction. Patching
    that hook lands the owner's revocation exactly in the gap; the nested call
    uses the real function so it is not itself re-entrantly revoked.
    """
    real = crud_mod.check_permissions_grantable
    state = {"n": 0}

    def racing(editor_perms, permissions):
        state["n"] += 1
        if state["n"] == 1 and permissions:
            crud_mod.check_permissions_grantable = real
            try:
                server_manager.update_role(
                    user_id=owner.id,
                    role_id=editor_role.id,
                    permissions=dict(remaining),
                )
            finally:
                crud_mod.check_permissions_grantable = racing
        return real(editor_perms, permissions)

    crud_mod.check_permissions_grantable = racing
    return real, state


def test_update_role_denied_when_manage_revoked_in_gap(server_manager, two_users):
    server, owner, actor, editor_role, target = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "roles.manage") is True

    # Count the actor's own roles.manage gate: the early verdict plus the
    # authoritative re-derivation under the lock. The nested owner revocation
    # uses a different user id and is not counted.
    real_require = server_manager.require_permission
    counts = {"require": 0}

    def counting_require(user_id, server_id, perm, channel_id=None):
        if user_id == actor.id and perm == "roles.manage":
            counts["require"] += 1
        return real_require(user_id, server_id, perm, channel_id)

    server_manager.require_permission = counting_require

    real, state = _revoke_in_gap(server_manager, owner, editor_role, _EDITOR_REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.update_role(
                user_id=actor.id,
                role_id=target.id,
                permissions=dict(_TARGET_REQUEST),
            )
        assert counts["require"] >= 2, "authority was never re-derived before the write"
    finally:
        crud_mod.check_permissions_grantable = real
        server_manager.require_permission = real_require

    after = server_manager.get_role(target.id, owner.id)
    assert after.permissions.get("roles.manage") is not True, (
        "target role was rewritten with revoked authority"
    )


def test_update_role_allowed_when_manage_unchanged(server_manager, two_users):
    server, owner, actor, _editor_role, target = _setup(server_manager, two_users)
    updated = server_manager.update_role(
        user_id=actor.id,
        role_id=target.id,
        permissions={"messages.send": True},
    )
    assert updated.permissions.get("messages.send") is True
