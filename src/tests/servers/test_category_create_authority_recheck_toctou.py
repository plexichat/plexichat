"""Stale-authority regression for server category creation.

``ChannelHandler.create_category`` checks ``channels.manage`` BEFORE the
position probe and the INSERT, with no transaction or advisory lock. Peers
rewrite permission bits with ``update_role`` under the shared 142 -> 143
advisory locks, so a revocation can land in that check->write gap and still
mint a category carrying authority the editor no longer holds. The fix
re-derives the gate under the shared namespace-143 lock immediately before
the INSERT, exactly as ``update_channel`` does, and fails closed.

The revocation is injected by patching the manager's ``_generate_id``: it is
called after every early gate but immediately before the INSERT, so the
revocation lands precisely in the gap the fix closes.
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

_GRANTED = {
    "administrator": False,
    "channels.manage": True,
    "roles.manage": True,
}
_REVOKED = {
    "administrator": False,
    "channels.manage": False,
    "roles.manage": True,
}


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Category-create TOCTOU server")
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


def _category_row(server_manager, server_id, name):
    return server_manager._db.fetch_one(
        "SELECT id FROM srv_categories WHERE server_id = ? AND name = ?",
        (server_id, name),
    )


def test_create_category_denied_when_manage_revoked_in_gap(server_manager, two_users):
    server, owner, actor, role = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "channels.manage") is True
    assert _category_row(server_manager, server.id, "Escalated category") is None

    real_generate, _state = _revoke_in_gap(server_manager, owner, role, _REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.create_category(
                user_id=actor.id,
                server_id=server.id,
                name="Escalated category",
            )
    finally:
        server_manager._generate_id = real_generate

    assert (
        _category_row(server_manager, server.id, "Escalated category") is None
    ), "category minted with revoked channels.manage"


def test_create_category_allowed_when_manage_unchanged(server_manager, two_users):
    server, owner, actor, _role = _setup(server_manager, two_users)
    created = server_manager.create_category(
        user_id=actor.id,
        server_id=server.id,
        name="Legit category",
    )
    assert created.name == "Legit category"
