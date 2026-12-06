"""Server role CRUD must not derive owner authority from a malformed owner row.

``assign_role`` was hardened to require a genuine ``int`` ``srv_servers.owner_id``
before treating the actor as owner (``type(fresh_owner_id) is not int`` -> fail
closed).  The sibling role-CRUD paths (``create_role`` / ``update_role`` /
``delete_role`` / ``move_role``) used a loose ``server.owner_id == user_id``
comparison.  A malformed-but-coercible owner value such as a float id makes that
comparison true for a non-owner (``100.0 == 100``), so a ``roles.manage`` holder
is treated as the server owner and can edit roles at/above their own rank,
including the @everyone role -- the exact escalation the strict-int gate in
``assign_role`` exists to prevent.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import RoleHierarchyError


def test_update_role_denies_high_role_on_malformed_float_owner_row(
    fresh_server, monkeypatch
):
    """A float-coded owner row must not promote a moderator to owner."""
    server = fresh_server["server"]
    member = fresh_server["member"]
    servers = fresh_server["servers"]

    # Moderator role with roles.manage, deliberately below the target role.
    mod_role = servers.create_role(
        server.owner_id, server.id, "mod", permissions={"roles.manage": True}
    )
    servers.move_role(server.owner_id, mod_role.id, 10)
    servers.assign_role(server.owner_id, server.id, member.id, mod_role.id)

    # A high role that the moderator does not outrank (position 30 > 10).
    high = servers.create_role(server.owner_id, server.id, "high", permissions={})
    servers.move_role(server.owner_id, high.id, 30)

    # Simulate a malformed-but-coercible owner row from the authoritative store.
    # The real code path (RoleCrudMixin.update_role -> get_server -> owner gate)
    # is exercised; only the projected owner value is replaced. A loose ==
    # makes 100.0 == 100 true and grants owner authority; a strict-int gate
    # must refuse to treat this row as proof of ownership.
    real_get_server = servers.get_server

    def get_server(server_id, user_id):
        row = real_get_server(server_id, user_id)
        if row is not None and user_id == member.id:
            return SimpleNamespace(owner_id=float(member.id))
        return row

    monkeypatch.setattr(servers, "get_server", get_server)

    with pytest.raises(RoleHierarchyError):
        servers.update_role(member.id, high.id, name="escalated")


def test_genuine_int_owner_row_still_allows_high_role_edit(fresh_server):
    """Non-vacuity: a genuine integer owner row retains full authority."""
    server = fresh_server["server"]
    owner = fresh_server["owner"]
    servers = fresh_server["servers"]

    high = servers.create_role(owner.id, server.id, "high2", permissions={})
    servers.move_role(owner.id, high.id, 30)
    updated = servers.update_role(owner.id, high.id, name="owner-renamed")
    assert updated.name == "owner-renamed"
