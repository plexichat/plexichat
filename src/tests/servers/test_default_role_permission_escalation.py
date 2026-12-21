"""Regression: a non-owner must not be able to rewrite @everyone permissions.

``update_role`` refuses renaming/moving/deleting the default role, but it let
any holder of ``roles.manage`` add permissions to @everyone.  Because
``check_permissions_grantable`` only requires that the editor *possesses* the
permission, a moderator could grant ``roles.manage`` (or any other bit they
hold) to @everyone and hand that capability to every member of the server.

The owner may still edit @everyone (the long-standing, intended behaviour).

The owner-only gate itself was resolved before ``update_role`` took the shared
142 -> 143 advisory locks, and ``transfer_ownership`` takes none of them. An
owner who transferred the server in the check->write gap therefore still
rewrote @everyone: the under-lock re-derivation checked the actor's rank but
never the default-role rule. ``update_role`` now re-asserts that gate against
the fresh owner verdict under the lock.
"""

import pytest

import src.core.servers.handlers.roles.crud as crud_mod


def test_moderator_cannot_grant_permissions_to_everyone(server_with_members):
    server, owner, admin_user, member_user, outsider, admin_role, servers = (
        server_with_members
    )

    # Give a non-owner member the roles.manage capability and a real role row so
    # they clear both the capability and the rank gate for @everyone (pos 0).
    mod_role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="RoleMod",
        permissions={"roles.manage": True},
    )
    servers.assign_role(owner.id, server.id, member_user.id, mod_role.id)

    default_role = [r for r in servers.get_roles(owner.id, server.id) if r.is_default][
        0
    ]

    # Before the fix this succeeded, so @everyone gained roles.manage and every
    # member with it -- a privilege escalation for the whole server.
    with pytest.raises(servers.DefaultRoleError):
        servers.update_role(
            member_user.id,
            default_role.id,
            permissions={"roles.manage": True},
        )

    after = servers.get_role(default_role.id, owner.id)
    assert not after.permissions.get("roles.manage")


def test_owner_can_still_grant_permissions_to_everyone(server_with_members):
    """The fix must not break the legitimate owner-only @everyone edit."""
    server, owner, admin_user, member_user, outsider, admin_role, servers = (
        server_with_members
    )

    default_role = [r for r in servers.get_roles(owner.id, server.id) if r.is_default][
        0
    ]

    updated = servers.update_role(
        owner.id,
        default_role.id,
        permissions={"messages.send": False},
    )
    assert updated.permissions.get("messages.send") is False


def test_default_role_edit_denied_when_ownership_transfers_in_gap(
    server_with_members, monkeypatch
):
    """The owner-only @everyone gate must be re-derived under the write lock.

    ``transfer_ownership`` is CAS-guarded but deliberately takes no 142 -> 143
    advisory lock, so ownership can move between ``update_role``'s pre-lock
    gate and its under-lock re-derivation. Without the re-check the former
    owner still rewrote the permission bits every member inherits.
    """
    server, owner, _admin, member, _outsider, _admin_role, servers = server_with_members

    # A real role above @everyone carrying roles.manage: after losing
    # ownership the actor still clears the capability and rank gates, so only
    # the owner-only default-role rule can refuse the edit.
    staff_role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Owner staff",
        permissions={"roles.manage": True},
    )
    servers.assign_role(owner.id, server.id, owner.id, staff_role.id)
    assert staff_role.position >= 1

    default_role = [r for r in servers.get_roles(owner.id, server.id) if r.is_default][
        0
    ]

    real = crud_mod.role_edit_decision
    state = {"calls": 0, "transferred": False}

    def racing(**kwargs):
        state["calls"] += 1
        result = real(**kwargs)
        if state["calls"] == 1:
            # Land the transfer exactly in the check->write gap: the pre-lock
            # gate above already saw the old owner.
            monkeypatch.setattr(crud_mod, "role_edit_decision", real)
            servers.transfer_ownership(owner.id, server.id, member.id)
            state["transferred"] = True
        return result

    monkeypatch.setattr(crud_mod, "role_edit_decision", racing)

    with pytest.raises(servers.DefaultRoleError):
        servers.update_role(
            owner.id, default_role.id, permissions={"roles.manage": True}
        )

    # Non-vacuous: the transfer really landed in the gap and @everyone kept
    # its permissions.
    assert state["transferred"] is True
    after = servers.get_role(default_role.id, member.id)
    assert not after.permissions.get("roles.manage")
