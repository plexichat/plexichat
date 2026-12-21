"""remove_role must re-derive ``members.manage_roles`` under the write lock.

``remove_role`` checks the capability, the role rank and the target-member
rank BEFORE it opens the per-server transaction and takes the shared
142 -> 143 advisory locks. ``update_role`` rewrites permission bits under
those same locks, so a revocation can land in the check->write gap: the
under-lock re-derivation covers rank, ownership and the target-member
hierarchy but never the capability itself, so a de-authorized actor still
strips the role. The fix re-checks the capability under the held lock and
fails closed, mirroring ``assign_role``.
"""

import pytest

import src.core.servers.handlers.roles.assignments as assignments_mod
from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit


def test_remove_role_denied_when_manage_roles_revoked_in_gap(
    server_with_members, monkeypatch
):
    server, owner, admin, member, _outsider, admin_role, servers = server_with_members

    target_role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Low removable role",
        permissions={"messages.send": True},
    )
    servers.move_role(owner.id, target_role.id, 0)
    servers.assign_role(owner.id, server.id, member.id, target_role.id)
    assert target_role.id in [
        r.id for r in servers.get_member_roles(server.id, member.id)
    ]
    assert servers.has_permission(admin.id, server.id, "members.manage_roles") is True

    # Revoke the actor's members.manage_roles right after the pre-lock rank
    # gate, i.e. exactly in the check->write gap. Every other permission the
    # actor holds stays granted and both hierarchy decisions still hold, so
    # only an under-lock capability re-check can catch the revocation.
    remaining = {
        "administrator": False,
        "channels.manage": True,
        "members.kick": True,
        "members.ban": True,
        "members.manage_roles": False,
        "messages.manage": True,
        "messages.send": True,
    }
    real = assignments_mod.can_manage_role
    state = {"calls": 0, "revoked": False}

    def racing(user_roles, role, is_owner):
        state["calls"] += 1
        if state["calls"] == 1:
            monkeypatch.setattr(assignments_mod, "can_manage_role", real)
            servers.update_role(
                user_id=owner.id,
                role_id=admin_role.id,
                permissions=dict(remaining),
            )
            state["revoked"] = True
        return real(user_roles, role, is_owner)

    monkeypatch.setattr(assignments_mod, "can_manage_role", racing)

    with pytest.raises(PermissionDeniedError):
        servers.remove_role(admin.id, server.id, member.id, target_role.id)

    # Non-vacuous: the revocation really landed in the gap, and the role was
    # not stripped from the member afterwards.
    assert state["revoked"] is True
    removed = [r.id for r in servers.get_member_roles(server.id, member.id)]
    assert target_role.id in removed
