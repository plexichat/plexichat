"""update_role must re-derive the destination position ceiling under the lock.

The ``position`` parameter is an alternate path to the ordering change
``move_role`` performs, but ``update_role`` validated the destination against
the actor's rank BEFORE taking the shared 142 -> 143 advisory locks. A demotion
in that gap leaves the target role below the actor (so the under-lock hierarchy
decision on the role's *old* position still passes) while the requested
destination is now at/above the actor's fresh rank -- exactly the ceiling
``move_role`` re-derives under the lock. Without the re-check the position
update lands; the fix refuses it.
"""

import pytest

import src.core.servers.handlers.roles.crud as crud_mod
from src.core.servers.exceptions import RoleHierarchyError

pytestmark = pytest.mark.unit


def test_update_role_denied_when_position_ceiling_lowered_in_gap(
    server_with_members, monkeypatch
):
    server, owner, admin, _member, _outsider, admin_role, servers = server_with_members

    # Give the actor the role-edit capability and put it well above the role
    # it will edit, so the pre-lock rank check passes.
    servers.update_role(
        user_id=owner.id,
        role_id=admin_role.id,
        permissions={
            "administrator": False,
            "channels.manage": True,
            "members.manage_roles": True,
            "messages.manage": True,
            "roles.manage": True,
        },
    )
    servers.move_role(owner.id, admin_role.id, 5)

    target_role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Low movable role",
        permissions={},
    )
    servers.move_role(owner.id, target_role.id, 1)
    assert servers.has_permission(admin.id, server.id, "roles.manage") is True

    # Demote the actor right after the pre-lock hierarchy/grantability decision,
    # i.e. exactly in the check->write gap. The target role's old position (1)
    # stays below the actor's fresh rank (2), so only the destination ceiling
    # (4 >= 2) can catch the now-too-high move.
    real = crud_mod.role_edit_decision
    state = {"calls": 0, "demoted": False}

    def racing(**kwargs):
        state["calls"] += 1
        if state["calls"] == 1:
            monkeypatch.setattr(crud_mod, "role_edit_decision", real)
            servers.move_role(owner.id, admin_role.id, 2)
            state["demoted"] = True
        return real(**kwargs)

    monkeypatch.setattr(crud_mod, "role_edit_decision", racing)

    with pytest.raises(RoleHierarchyError):
        servers.update_role(user_id=admin.id, role_id=target_role.id, position=4)

    # Non-vacuous: the demotion really landed in the gap and the role did not
    # move to the no-longer-authorized position.
    assert state["demoted"] is True
    assert servers.get_role(target_role.id, owner.id).position == 1
