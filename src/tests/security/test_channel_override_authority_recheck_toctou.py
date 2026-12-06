"""Stale-authority regression for channel-override deletion.

``RoleOverrideMixin.delete_channel_override`` resolves both authority gates --
the server-scoped ``channels.manage`` verdict and the override-target hierarchy
guard -- BEFORE opening the transaction that commits the privileged
``srv_channel_overrides`` DELETE and its audit row. A peer ``update_role`` that
revokes ``channels.manage`` (or promotes the override target) in that
check->write gap therefore still deletes the override. Its already-fixed
sibling ``set_channel_override`` now re-derives the verdict under the shared
lock; this path did not. The fix re-derives under the same lock immediately
before the privileged write.
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError, RoleHierarchyError

pytestmark = [pytest.mark.security, pytest.mark.servers]

_EDITOR = {"channels.manage": True, "messages.send": True}
_REVOKED = {"channels.manage": False, "messages.send": True}


def _setup(fresh_server, user_pool):
    server = fresh_server["server"]
    owner = fresh_server["owner"]
    servers = fresh_server["servers"]
    actor = user_pool.get_user()
    target = user_pool.get_user()
    servers.add_member(server.id, actor.id)
    servers.add_member(server.id, target.id)
    channel = servers.create_channel(
        owner.id,
        server.id,
        "override-delete-toctou",
        channel_type=servers.ChannelType.TEXT,
    )
    editor_role = servers.create_role(
        owner.id, server.id, "Override editor", permissions=dict(_EDITOR)
    )
    servers.assign_role(owner.id, server.id, actor.id, editor_role.id)
    servers.set_channel_override(
        owner.id, channel.id, "member", target.id, allow={"messages.send": True}
    )
    assert servers.has_permission(actor.id, server.id, "channels.manage") is True
    return server, owner, servers, actor, target, channel, editor_role


def _revoke_manage_in_gap(test_db, servers, owner, editor_role):
    """Revoke channels.manage immediately before the override DELETE txn.

    ``begin_transaction`` is called by the override writer after every early
    gate. Revoking there (before any transaction is open) models a concurrent
    privileged peer landing in the check->write gap. The revocation's own
    ``update_role`` takes a second transaction and is not re-entrant.
    """
    real_begin = test_db.begin_transaction
    state = {"n": 0}

    def racing_begin():
        state["n"] += 1
        if state["n"] == 1:
            servers.update_role(
                user_id=owner.id,
                role_id=editor_role.id,
                permissions=dict(_REVOKED),
            )
        return real_begin()

    return real_begin, racing_begin, state


def _promote_target_in_gap(test_db, servers, owner, server_id, target):
    """Raise the override target above the actor immediately before the DELETE."""
    real_begin = test_db.begin_transaction
    state = {"n": 0}

    def racing_begin():
        state["n"] += 1
        if state["n"] == 1:
            higher = servers.create_role(
                owner.id, server_id, "Promoted target", permissions={}
            )
            servers.assign_role(owner.id, server_id, target.id, higher.id)
        return real_begin()

    return real_begin, racing_begin, state


def _overrides_for(test_db, channel_id):
    return test_db.fetch_all(
        "SELECT id, target_id FROM srv_channel_overrides WHERE channel_id = ?",
        (channel_id,),
    )


def test_delete_override_denied_when_manage_revoked_in_gap(
    fresh_server, user_pool, test_db, monkeypatch
):
    server, owner, servers, actor, target, channel, editor_role = _setup(
        fresh_server, user_pool
    )
    assert len(_overrides_for(test_db, channel.id)) == 1
    real_begin, racing_begin, state = _revoke_manage_in_gap(
        test_db, servers, owner, editor_role
    )
    monkeypatch.setattr(test_db, "begin_transaction", racing_begin)
    try:
        with pytest.raises(PermissionDeniedError):
            servers.delete_channel_override(actor.id, channel.id, "member", target.id)
    finally:
        monkeypatch.setattr(test_db, "begin_transaction", real_begin)

    assert state["n"] >= 2
    assert len(_overrides_for(test_db, channel.id)) == 1


def test_delete_override_denied_when_target_outRanks_actor_in_gap(
    fresh_server, user_pool, test_db, monkeypatch
):
    server, owner, servers, actor, target, channel, _editor_role = _setup(
        fresh_server, user_pool
    )
    real_begin, racing_begin, state = _promote_target_in_gap(
        test_db, servers, owner, server.id, target
    )
    monkeypatch.setattr(test_db, "begin_transaction", racing_begin)
    try:
        with pytest.raises(RoleHierarchyError):
            servers.delete_channel_override(actor.id, channel.id, "member", target.id)
    finally:
        monkeypatch.setattr(test_db, "begin_transaction", real_begin)

    assert state["n"] >= 2
    assert len(_overrides_for(test_db, channel.id)) == 1


def test_delete_override_allowed_when_authority_unchanged(
    fresh_server, user_pool, test_db
):
    server, owner, servers, actor, target, channel, _editor_role = _setup(
        fresh_server, user_pool
    )
    assert servers.delete_channel_override(actor.id, channel.id, "member", target.id)
    assert _overrides_for(test_db, channel.id) == []
