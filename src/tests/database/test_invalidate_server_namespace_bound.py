"""Server cache invalidation must stay inside the mutated server's namespace.

``invalidate_server`` used to ignore its argument and evict ``servers:*``:
one server's settings write wiped every other server's cached entries, so a
multi-node fleet re-fetched the whole namespace on every mutation. Stubs are
in-process only -- no live Valkey and no sleeps.
"""

from typing import cast

import pytest

from src.core.database.cache import operations, session
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _offline_mem_only(monkeypatch):
    _mem_cache.clear()
    for module in (operations, session):
        monkeypatch.setattr(module, "get_client", lambda: None)
        monkeypatch.setattr(module, "is_available", lambda: False)
    yield
    _mem_cache.clear()


def test_invalidate_server_bounds_to_requested_server():
    keys = ("servers:1", "servers:2", "servers:10", "server:1", "server:2")
    for key in keys:
        mem_cache_set(key, ["v"], 60)

    invalidated = session.invalidate_server(1)

    assert invalidated > 0
    # The mutated server's entries are dropped (both key shapes).
    assert mem_cache_get("servers:1") is None
    assert mem_cache_get("server:1") is None
    # Unrelated servers -- including a numeric-prefix neighbour -- survive.
    assert mem_cache_get("servers:2") is not None
    assert mem_cache_get("servers:10") is not None
    assert mem_cache_get("server:2") is not None


def test_invalidate_server_rejects_glob_metacharacters():
    mem_cache_set("servers:1", ["v"], 60)
    mem_cache_set("servers:2", ["v"], 60)

    assert session.invalidate_server(cast(int, "1,*")) == 0

    assert mem_cache_get("servers:1") is not None
    assert mem_cache_get("servers:2") is not None
