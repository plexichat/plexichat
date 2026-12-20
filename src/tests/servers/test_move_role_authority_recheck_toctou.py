"""move_role must re-derive the actor's authority under the 142 -> 143 lock.

``RoleCrudMixin.move_role`` computes the ``roles.manage`` gate, the target-rank
check and the destination ceiling BEFORE any write, then issues a CAS update
keyed only on the target role's position. It used to take no transaction and no
advisory lock, so a concurrent ``update_role``/``assign_role`` (serialized on
the shared 142 -> 143 RBAC locks) can demote the actor in the check->write gap
and the move still lands above the actor's new rank. The sibling
``update_role`` and ``delete_role`` re-derive the whole verdict under the held
transaction; ``move_role`` must do the same and fail closed.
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

    The pre-lock hierarchy checks must see the original (manageable) rank, so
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
            # Same grant, lower rank: only the rank/ceiling checks can refuse.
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


def test_move_role_denied_when_actor_demoted_in_gap(fresh_server, monkeypatch):
    server, owner, servers = fresh_server
    moderator = _new_member(servers, server, "role_move_mod")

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
        servers.move_role(moderator.id, target.id, 6)

    # Non-vacuous: the fix must actually re-read the actor's rank under the
    # lock; the pre-fix code never did, so the move landed.
    assert state["race"] is True
    assert state["demoted_reads"] >= 1
    row = servers.role_handler.db.fetch_one(
        "SELECT position FROM srv_roles WHERE id = ?", (target.id,)
    )
    assert row is not None
    assert row["position"] == 5


def test_move_role_allowed_when_authority_unchanged(fresh_server):
    server, owner, servers = fresh_server
    moderator = _new_member(servers, server, "role_move_mod_ok")

    mod_role = servers.create_role(
        owner.id, server.id, "mod", permissions={"roles.manage": True}
    )
    servers.move_role(owner.id, mod_role.id, 10)
    servers.assign_role(owner.id, server.id, moderator.id, mod_role.id)

    target = servers.create_role(owner.id, server.id, "target", permissions={})
    servers.move_role(owner.id, target.id, 5)

    moved = servers.move_role(moderator.id, target.id, 6)
    assert moved.position == 6
