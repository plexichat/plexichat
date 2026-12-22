"""Every cache key variant of a user's server list must be invalidated.

``ServerManager.get_servers`` is ``@cached(ttl=15, prefix="user_servers")``.
The READY payload calls it with the default limit, which files the entry under
the bare ``user_servers:int:<uid>`` key, while paged HTTP callers append
``:limit:int:<n>``. Two invalidators missed variants:

* ``invalidate_user_servers`` globbed only ``user_servers:int:<uid>:*``, so the
  READY key survived a join/leave/rename and READY kept serving the stale guild
  list until the 15 s TTL expired.
* ``ServerManager.get_servers.invalidate(uid)`` dropped ``uid`` as if it were
  the bound ``self``, building the bare ``user_servers`` prefix key -- a key the
  decorator never writes -- so it evicted nothing.

These tests warm the real keys through the manager, invalidate, and prove the
next read (and READY) recomputes instead of replaying the stale list.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.api.websocket.handlers.connection import ConnectionHandler
from src.core.database import invalidate_user_servers

pytestmark = [pytest.mark.servers, pytest.mark.security]


def _drop_membership(server_manager, user_id: int) -> None:
    """Delete membership rows behind the caches' back.

    Only the cache state may decide what the next read returns: going through
    a manager mutation would run its own invalidation and mask the invalidator
    under test. Direct writes do not invalidate the database read cache, so
    clear that tier explicitly too.
    """
    db = server_manager._db
    db.execute(
        "DELETE FROM srv_member_roles WHERE member_id IN "
        "(SELECT id FROM srv_members WHERE user_id = ?)",
        (user_id,),
    )
    db.execute("DELETE FROM srv_members WHERE user_id = ?", (user_id,))
    with db._query_cache_lock:
        db._query_cache.clear()


def test_invalidate_user_servers_clears_default_limit_key(server_manager, user_pool):
    user = user_pool.get_user()
    server_manager.create_server(user.id, "Warm Guild")
    # READY warms the default-limit key; a paged caller warms the other variant.
    assert len(server_manager.get_servers(user.id)) == 1
    assert len(server_manager.get_servers(user.id, 200)) == 1

    invalidate_user_servers(user.id)

    _drop_membership(server_manager, user.id)
    assert server_manager.get_servers(user.id) == []
    assert server_manager.get_servers(user.id, 200) == []


def test_get_servers_invalidate_clears_all_limit_variants(server_manager, user_pool):
    user = user_pool.get_user()
    server_manager.create_server(user.id, "Warm Guild")
    assert len(server_manager.get_servers(user.id)) == 1
    assert len(server_manager.get_servers(user.id, 200)) == 1

    # This is how the join path calls it (``self.manager.get_servers`` is a
    # bound method, so ``self`` is not part of the arguments).
    server_manager.get_servers.invalidate(user.id)

    _drop_membership(server_manager, user.id)
    assert server_manager.get_servers(user.id) == []
    assert server_manager.get_servers(user.id, 200) == []


@pytest.mark.asyncio
async def test_ready_reflects_new_server_after_route_invalidation(
    server_manager, user_pool
):
    user = user_pool.get_user()
    handler = ConnectionHandler(session_manager=Mock(), servers_module=server_manager)

    ready = await handler._build_ready_payload(
        user.id, "sess-1", token_info=SimpleNamespace(username="ready-user")
    )
    assert ready["guilds"] == []

    server = server_manager.create_server(user.id, "Created Later")
    # POST /servers invalidates the viewer's server lists right after create.
    invalidate_user_servers(user.id)

    ready = await handler._build_ready_payload(
        user.id, "sess-2", token_info=SimpleNamespace(username="ready-user")
    )
    assert [guild["id"] for guild in ready["guilds"]] == [str(server.id)]
