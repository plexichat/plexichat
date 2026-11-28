"""Server channel-list invalidation must stay inside the mutated server.

``invalidate_server_channels`` used to invalidate ``channels:*:<sid>*``: a
single channel write on server 1 also evicted every cached entry whose server
id merely contained ``1`` (10, 11, 100, ...). On a scaled fleet that turns a
small write into a fleet-wide re-fetch of a high-cardinality namespace. The
helper also never cleared the real ``server_channels:<sid>`` row key or the
``@cached`` channel-list rows. In-process stubs only -- no live Valkey and no
sleeps.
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


def test_invalidate_server_channels_bounds_to_requested_server():
    keys = (
        # The mutated server: legacy tier, real row key, @cached row shape.
        "channels:viewer:1:list",
        "server_channels:1",
        "server_channels:int:9:int:1:None",
        # Numeric-prefix neighbours that the substring glob used to evict.
        "channels:viewer:10:list",
        "channels:viewer:11:list",
        "server_channels:10",
        "server_channels:int:9:int:10:None",
    )
    for key in keys:
        mem_cache_set(key, ["v"], 60)

    invalidated = session.invalidate_server_channels(1)

    assert invalidated > 0
    assert mem_cache_get("channels:viewer:1:list") is None
    assert mem_cache_get("server_channels:1") is None
    assert mem_cache_get("server_channels:int:9:int:1:None") is None
    # Neighbours whose ids merely contain "1" survive.
    assert mem_cache_get("channels:viewer:10:list") is not None
    assert mem_cache_get("channels:viewer:11:list") is not None
    assert mem_cache_get("server_channels:10") is not None
    assert mem_cache_get("server_channels:int:9:int:10:None") is not None


def test_invalidate_server_channels_rejects_glob_metacharacters():
    keys = ("channels:viewer:1:list", "server_channels:1")
    for key in keys:
        mem_cache_set(key, ["v"], 60)

    assert session.invalidate_server_channels(cast(int, "1,*")) == 0

    for key in keys:
        assert mem_cache_get(key) is not None
