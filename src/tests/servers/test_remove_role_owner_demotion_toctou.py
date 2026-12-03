"""remove_role must re-derive ownership under the 142/143 locks, not reuse a
pre-lock verdict.

``transfer_ownership`` is CAS-guarded but deliberately does NOT take the
142 -> 143 advisory locks that ``remove_role`` holds across its under-lock
re-check + DELETE. An actor who is the owner at the pre-lock hierarchy
check can lose ownership in the check->write gap. The pre-lock
``is_owner=True`` makes both ``can_manage_role`` and ``can_manage_member``
return True unconditionally, so a now-former owner can strip a role
at/above their (now lower) rank from a member they can no longer manage.

This test makes the authoritative owner read at write time report a
different owner, deterministically landing the ownership loss in the
check->write gap. It passes only when remove_role re-derives ownership
from that row under the lock and fails closed. Without the fix that owner
query is never issued, so the removal succeeds and the test fails.
"""

import pytest

from src.core.servers.exceptions import RoleHierarchyError


def test_remove_role_denies_when_actor_loses_ownership_in_gap(
    server_with_members, monkeypatch
):
    server, owner, _admin, member, outsider, _admin_role, servers = server_with_members

    # A role above the owner's own (default, position 0) rank, assigned to
    # the member. The pre-lock owner verdict bypasses both hierarchy gates;
    # at write time a non-owner must be denied by them.
    target_role = servers.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Above Rank Role",
        permissions={},
    )
    assert target_role.position > 0
    owner_max = max(
        int(r["position"]) for r in servers._get_member_role_rows(server.id, owner.id)
    )
    assert owner_max < target_role.position
    servers.assign_role(owner.id, server.id, member.id, target_role.id)
    assert target_role.id in [
        r.id for r in servers.get_member_roles(server.id, member.id)
    ]

    real_fetch_one = servers._db.fetch_one
    state = {"race": False, "owner_overrides": 0}

    def racing_fetch_one(sql, params=None):
        # The under-lock role-position re-read is the exact point a
        # concurrent transfer_ownership can land (it takes no 142/143 lock).
        if (
            not state["race"]
            and isinstance(sql, str)
            and sql.startswith("SELECT position FROM srv_roles")
            and params == (target_role.id,)
        ):
            state["race"] = True
        # From that point on, the authoritative owner row says the actor
        # is no longer the owner. Without the fix this query is never
        # issued here.
        if (
            state["race"]
            and isinstance(sql, str)
            and sql.startswith("SELECT owner_id FROM srv_servers")
            and params == (server.id,)
        ):
            state["owner_overrides"] += 1
            return {"owner_id": outsider.id}
        return real_fetch_one(sql, params)

    monkeypatch.setattr(servers._db, "fetch_one", racing_fetch_one)

    with pytest.raises(RoleHierarchyError):
        servers.remove_role(owner.id, server.id, member.id, target_role.id)

    # Non-vacuity: the gap was reached, the write-time owner read was
    # observed, and the role was NOT stripped from the member.
    assert state["race"] is True
    assert state["owner_overrides"] >= 1
    assert target_role.id in [
        r.id for r in servers.get_member_roles(server.id, member.id)
    ]
