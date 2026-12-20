"""assign_role must re-derive ``members.manage_roles`` under the write lock.

``assign_role`` checks the capability, the role rank and the target-member
rank BEFORE it opens the per-server transaction and takes the shared
142 -> 143 advisory locks. ``update_role`` rewrites permission bits under
those same locks, so a revocation can land in the check->write gap: the
under-lock re-derivation covers rank, ownership and grantability but never
the capability itself, so a de-authorized actor still attaches the role.
The fix re-checks the capability under the held lock and fails closed.
"""

import pytest

import src.core.servers.handlers.roles.assignments as assignments_mod
from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit


def test_assign_role_denied_when_manage_roles_revoked_in_gap(
    server_with_members, monkeypatch
):
    server, owner, admin, member, _outsider, admin_role, servers = server_with_members

    target_role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Low assignable role",
        permissions={"messages.send": True},
    )
    servers.move_role(owner.id, target_role.id, 0)
    assert servers.has_permission(admin.id, server.id, "members.manage_roles") is True

    # Revoke the actor's members.manage_roles right after the pre-lock
    # grantability gate, i.e. exactly in the check->write gap. Every other
    # permission the target role carries stays granted, so the under-lock
    # grantability re-check alone cannot catch the revocation.
    remaining = {
        "administrator": False,
        "channels.manage": True,
        "members.kick": True,
        "members.ban": True,
        "members.manage_roles": False,
        "messages.manage": True,
        "messages.send": True,
    }
    real = assignments_mod.check_permissions_grantable
    state = {"calls": 0, "revoked": False}

    def racing(editor_perms, permissions):
        state["calls"] += 1
        if state["calls"] == 1:
            monkeypatch.setattr(assignments_mod, "check_permissions_grantable", real)
            servers.update_role(
                user_id=owner.id,
                role_id=admin_role.id,
                permissions=dict(remaining),
            )
            state["revoked"] = True
        return real(editor_perms, permissions)

    monkeypatch.setattr(assignments_mod, "check_permissions_grantable", racing)

    with pytest.raises(PermissionDeniedError):
        servers.assign_role(admin.id, server.id, member.id, target_role.id)

    # Non-vacuous: the revocation really landed in the gap, and the role was
    # not attached to the grantee afterwards.
    assert state["revoked"] is True
    assigned = [r.id for r in servers.get_member_roles(server.id, member.id)]
    assert target_role.id not in assigned
