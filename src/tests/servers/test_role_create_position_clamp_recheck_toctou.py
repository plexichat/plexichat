"""create_role must re-clamp the new position against the fresh rank.

The new role's position (max + 1, clamped below the actor's highest role) was
computed BEFORE the transaction took the shared 142 -> 143 advisory locks.
A demotion in the check->write gap leaves that clamp stale, so a non-owner can
mint a role above their fresh rank. The fix re-derives the rank under the lock
and re-clamps the position before the INSERT.
"""

import pytest

pytestmark = pytest.mark.unit


def test_create_role_position_reclamped_when_actor_demoted_in_gap(
    server_with_members, monkeypatch
):
    server, owner, admin, _member, _outsider, admin_role, servers = server_with_members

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

    # The timestamp is resolved right after the position clamp and before the
    # transaction/locks: demote the actor there, exactly in the check->write
    # gap. The capability survives the demotion, so only a fresh rank re-clamp
    # can keep the new role below the actor.
    real_timestamp = servers._get_timestamp
    state = {"demoted": False}

    def racing_timestamp():
        if not state["demoted"]:
            monkeypatch.setattr(servers, "_get_timestamp", real_timestamp)
            servers.move_role(owner.id, admin_role.id, 2)
            state["demoted"] = True
        return real_timestamp()

    monkeypatch.setattr(servers, "_get_timestamp", racing_timestamp)

    created = servers.create_role(
        user_id=admin.id,
        server_id=server.id,
        name="Sneaky high role",
        permissions={},
    )

    # Non-vacuous: the demotion really landed in the gap and the minted role
    # sits below the actor's fresh rank instead of the stale one.
    assert state["demoted"] is True
    assert created.position < 2
