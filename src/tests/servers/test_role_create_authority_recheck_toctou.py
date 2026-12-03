"""Stale-authority regression for server role creation.

``RoleCRUDMixin.create_role`` checks ``roles.manage`` and the grantability
ceiling (which permissions the editor may delegate) BEFORE it opens the
per-server write transaction, then inserts the new role inside that
transaction. Role updates rewrite permission bits under the shared 142 -> 143
advisory locks, disjoint from the role-quota lock held here, so a concurrent
revocation can land in the check->write gap and still mint a role carrying
permissions the editor no longer holds. The fix re-derives both verdicts
under the held transaction and fails closed.

The revocation is injected by patching ``_generate_id``: create_role calls it
after every early gate but immediately before the guarded INSERT, so the
revocation lands exactly in the gap the fix closes.
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

_GRANTED = {
    "roles.manage": True,
    "channels.manage": True,
    "administrator": False,
}
_REVOKED = {
    "roles.manage": False,
    "channels.manage": True,
    "administrator": False,
}


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Role-create TOCTOU server")
    server_manager.add_member(server.id, actor.id)
    role = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Manager role",
        permissions=dict(_GRANTED),
    )
    server_manager.assign_role(owner.id, server.id, actor.id, role.id)
    return server, owner, actor, role


def _revoke_in_gap(server_manager, owner, role, remaining):
    """Revoke ``roles.manage`` after the early gates, before the INSERT."""
    real_generate = server_manager._generate_id
    state = {"n": 0}

    def racing_generate():
        state["n"] += 1
        if state["n"] == 1:
            server_manager.update_role(
                user_id=owner.id,
                role_id=role.id,
                permissions=dict(remaining),
            )
        return real_generate()

    server_manager._generate_id = racing_generate
    return real_generate, state


def test_create_role_denied_when_manage_revoked_in_gap(server_manager, two_users):
    server, owner, actor, role = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "roles.manage") is True
    names_before = {r.name for r in server_manager.get_roles(owner.id, server.id)}

    real_generate, _state = _revoke_in_gap(server_manager, owner, role, _REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.create_role(
                user_id=actor.id,
                server_id=server.id,
                name="Escalated role",
                permissions={"roles.manage": True},
            )
    finally:
        server_manager._generate_id = real_generate

    names_after = {r.name for r in server_manager.get_roles(owner.id, server.id)}
    assert "Escalated role" not in names_after, "role minted with revoked authority"
    assert names_after == names_before


def test_create_role_allowed_when_manage_unchanged(server_manager, two_users):
    server, owner, actor, _role = _setup(server_manager, two_users)
    created = server_manager.create_role(
        user_id=actor.id,
        server_id=server.id,
        name="Legit role",
        permissions={"roles.manage": True},
    )
    assert created.name == "Legit role"
