"""Member updates must re-derive the owner/hierarchy verdict under the lock.

``update_member`` (timeout / mute / deafen / nickname on another member)
authorizes against a pre-lock snapshot, then takes advisory namespace 142 and
re-checks only the *permission* bits before writing. ``assign_role`` /
``update_role`` take the same 142 lock, so a promotion of the target that
commits between the snapshot and the lock is invisible to the write: a
lower-ranked moderator still times out / mutes a member who now outranks them.

These tests land that promotion deterministically in the gap and pass only
when the write-time re-derivation re-reads the authoritative role rows and
fails closed.
"""

import time

import pytest

from src.core.servers.exceptions import RoleHierarchyError
from src.core.servers.manager.member_role_rows_cache import (
    invalidate_member_role_rows_cache,
)


def _drop_stale_authz_rows(servers) -> None:
    """Force the next role-row resolution to read the authoritative tables.

    The fixture's join/assign writes happen inside one test in well under the
    per-instance query-result cache TTL, so a pre-assignment empty join result
    can still be cached when the hierarchy check reads it. Drop both tiers;
    this only makes the test observe committed state (a real request after the
    short TTL would).
    """
    invalidate_member_role_rows_cache()
    cache = getattr(servers._db, "_query_cache", None)
    lock = getattr(servers._db, "_query_cache_lock", None)
    if cache is not None and lock is not None:
        with lock:
            cache.clear()


def _install_promotion_race(monkeypatch, servers, target, state):
    """Promote ``target`` the moment the write transaction begins.

    The pre-lock hierarchy check must see the original (manageable) rank, so
    the fake role rows only apply once ``begin_transaction`` has run. Calls made
    after that point model the concurrent ``assign_role`` committing in the
    check->write gap.
    """
    real_begin = servers._db.begin_transaction
    real_role_rows = servers._get_member_role_rows
    state.update(race=False, target_reads_after_race=0)

    def racing_begin(*args, **kwargs):
        result = real_begin(*args, **kwargs)
        state["race"] = True
        return result

    def racing_role_rows(server_id, user_id, *args, **kwargs):
        if state["race"] and int(user_id) == int(target.id):
            state["target_reads_after_race"] += 1
            # Position far above the moderator's own highest role.
            return [{"id": 990_001, "position": 99}]
        return real_role_rows(server_id, user_id, *args, **kwargs)

    monkeypatch.setattr(servers._db, "begin_transaction", racing_begin)
    monkeypatch.setattr(servers, "_get_member_role_rows", racing_role_rows)


def test_timeout_denied_when_target_promoted_in_gap(
    server_with_members, monkeypatch
):
    server, _owner, admin_user, member_user, _outsider, _admin_role, servers = (
        server_with_members
    )
    _drop_stale_authz_rows(servers)
    state = {}
    _install_promotion_race(monkeypatch, servers, member_user, state)
    future = int(time.time() * 1000) + 3_600_000

    with pytest.raises(RoleHierarchyError):
        servers.update_member(
            admin_user.id, server.id, member_user.id, timeout_until=future
        )

    # Non-vacuous: the fix must actually re-read the target's rank under the
    # lock; the pre-fix code never did, so the timeout landed.
    assert state["race"] is True
    assert state["target_reads_after_race"] >= 1
    assert servers.get_member(server.id, member_user.id).timeout_until is None


def test_timeout_allowed_when_hierarchy_unchanged(server_with_members):
    server, _owner, admin_user, member_user, _outsider, _admin_role, servers = (
        server_with_members
    )
    _drop_stale_authz_rows(servers)
    future = int(time.time() * 1000) + 3_600_000

    updated = servers.update_member(
        admin_user.id, server.id, member_user.id, timeout_until=future
    )

    assert updated.timeout_until == future


def test_self_update_is_not_blocked_by_hierarchy(server_with_members):
    """Self-service updates stay allowed: the gate only governs other members."""
    server, _owner, _admin_user, member_user, _outsider, _admin_role, servers = (
        server_with_members
    )
    _drop_stale_authz_rows(servers)

    updated = servers.update_member(
        member_user.id, server.id, member_user.id, nickname="myself"
    )

    assert updated.nickname == "myself"
