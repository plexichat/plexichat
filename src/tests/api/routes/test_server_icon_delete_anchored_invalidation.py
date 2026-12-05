"""Server-icon deletion must evict only the mutated server's cached rows.

The delete route used ``invalidate_pattern(f"server:*{sid}*")``: the id was a
substring, so deleting server 7's icon evicted cached rows for 17, 70, 700,
... on every worker in the fleet. It also bypassed the anchored
``invalidate_server`` helper that clears the real ``server:<sid>`` /
``servers:<sid>`` row keys. This regression runs entirely in the in-memory
cache tier -- no live Valkey and no sleeps.
"""

import asyncio
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _offline_mem_only(monkeypatch):
    from src.core.database.cache import operations, session
    from src.core.database.cache.base import _mem_cache

    _mem_cache.clear()
    for module in (operations, session):
        monkeypatch.setattr(module, "get_client", lambda: None)
        monkeypatch.setattr(module, "is_available", lambda: False)
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    yield
    _mem_cache.clear()


def test_delete_server_icon_uses_anchored_row_keys(monkeypatch):
    import src.api as api
    from src.api.routes.avatars import routes as avatar_routes
    from src.core.database.cache import session
    from src.core.database.cache.base import mem_cache_get, mem_cache_set

    patterns = []
    original = session.invalidate_pattern
    monkeypatch.setattr(
        session,
        "invalidate_pattern",
        lambda pattern: (patterns.append(pattern), original(pattern))[1],
    )

    class _Servers:
        @staticmethod
        def get_server(sid, uid):
            return SimpleNamespace(owner_id=uid)

        @staticmethod
        def get_member(sid, uid):
            return None

        @staticmethod
        def has_permission(uid, sid, permission):
            return False

    class _Avatars:
        @staticmethod
        def delete_server_icon(sid):
            return True

    monkeypatch.setattr(api, "get_avatars", lambda: _Avatars())
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_guild_update", lambda *a, **k: None
    )

    keys = (
        "server:7",
        "servers:7",
        "server:17",
        "servers:17",
        "server:70",
        "servers:70",
        "server:700",
        "server:71",
    )
    for key in keys:
        mem_cache_set(key, ["v"], 60)

    result = asyncio.run(
        avatar_routes.delete_server_icon("7", SimpleNamespace(user_id=7))
    )
    assert result.success is True

    # The mutated server's real row keys are gone.
    assert mem_cache_get("server:7") is None
    assert mem_cache_get("servers:7") is None
    # Numeric-prefix and containing neighbours survive on every worker tier.
    for key in keys[2:]:
        assert mem_cache_get(key) is not None, key

    # No substring glob that could match a neighbour was emitted, and the
    # anchored row keys were explicitly named.
    assert "server:*7*" not in patterns
    assert all("*7*" not in pattern for pattern in patterns)
    assert "server:7" in patterns
    assert "servers:7" in patterns
