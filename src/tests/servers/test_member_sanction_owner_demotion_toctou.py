"""Member ban/kick must re-derive the owner/hierarchy verdict under the
write transaction, not reuse a pre-lock verdict.

``transfer_ownership`` / ``move_role`` / ``assign_role`` are CAS- or
advisory-locked on their own but take no lock shared with a ban/kick
sanction. An actor who is the owner at the pre-lock hierarchy check can
lose ownership (or the target gain rank) in the check->write gap. A stale
``is_owner=True`` makes ``can_manage_member`` return True unconditionally,
so a now-former owner can ban/kick a member they no longer outrank.

These tests make the authoritative owner read at write time report a
different owner, deterministically landing the ownership loss in the gap.
They pass only when the sanction re-derives ownership from that row under
the transaction and fails closed. Without the fix that query is never
issued, so the sanction succeeds and the test fails.
"""

import pytest

from src.core.servers.exceptions import CannotModifyOwnerError, RoleHierarchyError


def _install_race(monkeypatch, servers, server, outsider, state):
    real_fetch_one = servers._db.fetch_one
    real_begin = servers._db.begin_transaction
    state.update(race=False, owner_overrides=0)

    def racing_begin_transaction(*args, **kwargs):
        state["race"] = True
        return real_begin(*args, **kwargs)

    def racing_fetch_one(sql, params=None):
        if (
            state["race"]
            and isinstance(sql, str)
            and sql.startswith("SELECT owner_id FROM srv_servers")
            and params == (server.id,)
        ):
            state["owner_overrides"] += 1
            return {"owner_id": outsider.id}
        return real_fetch_one(sql, params)

    monkeypatch.setattr(servers._db, "begin_transaction", racing_begin_transaction)
    monkeypatch.setattr(servers._db, "fetch_one", racing_fetch_one)


def test_ban_member_denies_when_actor_loses_ownership_in_gap(
    server_with_members, monkeypatch
):
    server, owner, _admin, member, outsider, _admin_role, servers = server_with_members
    state = {}
    _install_race(monkeypatch, servers, server, outsider, state)

    with pytest.raises((CannotModifyOwnerError, RoleHierarchyError)):
        servers.ban_member(owner.id, server.id, member.id)

    assert state["race"] is True
    assert state["owner_overrides"] >= 1


def test_kick_member_denies_when_actor_loses_ownership_in_gap(
    server_with_members, monkeypatch
):
    server, owner, _admin, member, outsider, _admin_role, servers = server_with_members
    state = {}
    _install_race(monkeypatch, servers, server, outsider, state)

    with pytest.raises((CannotModifyOwnerError, RoleHierarchyError)):
        servers.kick_member(owner.id, server.id, member.id)

    assert state["race"] is True
    assert state["owner_overrides"] >= 1
