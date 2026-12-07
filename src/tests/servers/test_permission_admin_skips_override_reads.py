"""Administrators must not hydrate channel overrides that are discarded.

``apply_channel_overrides`` ignores every role/member override when the base
permission set already carries ``administrator`` -- it returns the full
permission vocabulary.  The single-channel resolver nevertheless ran a chunked
role-override scan and a member-override read on every cold channel-scoped
resolution, while the batch resolver already short-circuited on the same
condition.  These reads can never change the verdict, so this pins the
short-circuit: an owner/administrator resolution must not touch
``srv_channel_overrides`` at all, and must still return the full vocabulary.
"""

import pytest

from src.core.database.cache.base import mem_cache_clear_pattern


def _clear_caches(db):
    """Force the next permission resolution down the authoritative path."""
    mem_cache_clear_pattern("*")
    with db._query_cache_lock:
        db._query_cache.clear()
    db.reset_request_metrics()


def test_administrator_permission_resolution_skips_override_reads(
    db, server_with_members, monkeypatch
):
    server, owner, _admin_user, _member_user, _outsider, _admin_role, servers = (
        server_with_members
    )
    channel = servers.get_channels(owner.id, server.id)[0]
    _clear_caches(db)

    statements = []
    real_fetch_all = db.fetch_all
    real_fetch_one = db.fetch_one

    def fetch_all(sql, params=()):
        statements.append(sql)
        return real_fetch_all(sql, params)

    def fetch_one(sql, params=()):
        statements.append(sql)
        return real_fetch_one(sql, params)

    monkeypatch.setattr(db, "fetch_all", fetch_all)
    monkeypatch.setattr(db, "fetch_one", fetch_one)

    perms = servers.get_permissions(owner.id, server.id, channel.id)

    override_reads = [sql for sql in statements if "srv_channel_overrides" in sql]
    assert override_reads == [], (
        "administrator resolution hydrated channel overrides that "
        f"apply_channel_overrides() discards: {override_reads}"
    )
    # Behaviour is unchanged: the administrator still gets the full map, not
    # only the keys its roles happen to grant.
    assert perms.get("administrator") is True
    assert perms and all(perms.values())
