"""Stale-authority regression for server role deletion.

``RoleCrudMixin.delete_role`` computes the ``roles.manage`` gate and the
hierarchy verdict BEFORE it opens the per-server write transaction and takes
the 142 -> 143 advisory locks. A concurrent role update (which rewrites
permission bits and positions under those same locks) can demote the actor in
the check->write gap, yet the delete only CAS-checks the *target role's*
position, so a de-authorized actor still deletes a role now at/above their
rank. The sibling ``update_role`` re-derives the whole verdict under the held
transaction; ``delete_role`` must do the same and fail closed.
"""

import uuid

import pytest

from src.core.servers.exceptions import RoleHierarchyError

pytestmark = pytest.mark.unit


def _new_member(servers, server, prefix):
    tag = uuid.uuid4().hex[:8]
    user = servers._auth.register(
        f"{prefix}_{tag}", f"{prefix}_{tag}@example.com", "TestPass123!"
    )
    servers.add_member(server.id, user.id)
    return user


def _install_demotion_race(monkeypatch, servers, moderator, state):
    """Demote ``moderator`` the moment the write transaction begins.

    The pre-lock hierarchy check must see the original (manageable) rank, so
    the fake role rows only apply once ``begin_transaction`` has run. Reads
    after that point model the concurrent role edit committing in the
    check->write gap.
    """
    db = servers.role_handler.db
    real_begin = db.begin_transaction
    real_role_rows = servers._get_member_role_rows
    state.update(race=False, demoted_reads=0)

    def racing_begin(*args, **kwargs):
        result = real_begin(*args, **kwargs)
        state["race"] = True
        return result

    def racing_role_rows(server_id, user_id, *args, **kwargs):
        if state["race"] and int(user_id) == int(moderator.id):
            state["demoted_reads"] += 1
            # Same grant, lower rank: only the position ceiling can refuse it.
            return [
                {
                    "id": 990_002,
                    "position": 1,
                    "permissions": '{"roles.manage": true}',
                }
            ]
        return real_role_rows(server_id, user_id, *args, **kwargs)

    monkeypatch.setattr(db, "begin_transaction", racing_begin)
    monkeypatch.setattr(servers, "_get_member_role_rows", racing_role_rows)


def test_delete_role_denied_when_actor_demoted_in_gap(fresh_server, monkeypatch):
    server, owner, servers = fresh_server
    moderator = _new_member(servers, server, "role_del_mod")

    mod_role = servers.create_role(
        owner.id, server.id, "mod", permissions={"roles.manage": True}
    )
    servers.move_role(owner.id, mod_role.id, 10)
    servers.assign_role(owner.id, server.id, moderator.id, mod_role.id)

    target = servers.create_role(owner.id, server.id, "target", permissions={})
    servers.move_role(owner.id, target.id, 5)

    state = {}
    _install_demotion_race(monkeypatch, servers, moderator, state)

    with pytest.raises(RoleHierarchyError):
        servers.delete_role(moderator.id, target.id)

    # Non-vacuous: the fix must actually re-read the actor's rank under the
    # lock; the pre-fix code never did, so the delete landed.
    assert state["race"] is True
    assert state["demoted_reads"] >= 1
    row = servers.role_handler.db.fetch_one(
        "SELECT deleted FROM srv_roles WHERE id = ?", (target.id,)
    )
    assert row is not None
    assert row["deleted"] == 0


def test_delete_role_allowed_when_authority_unchanged(fresh_server):
    server, owner, servers = fresh_server
    moderator = _new_member(servers, server, "role_del_mod_ok")

    mod_role = servers.create_role(
        owner.id, server.id, "mod", permissions={"roles.manage": True}
    )
    servers.move_role(owner.id, mod_role.id, 10)
    servers.assign_role(owner.id, server.id, moderator.id, mod_role.id)

    target = servers.create_role(owner.id, server.id, "target", permissions={})
    servers.move_role(owner.id, target.id, 5)

    assert servers.delete_role(moderator.id, target.id) is True
    row = servers.role_handler.db.fetch_one(
        "SELECT deleted FROM srv_roles WHERE id = ?", (target.id,)
    )
    assert row is not None
    assert row["deleted"] == 1
