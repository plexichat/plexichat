"""A shared-cache miss must cost exactly one broker round trip.

``cache_get`` and the ``@cached`` decorator's ``_shared_read`` prefer the raw
``GET`` so the byte ceiling is applied before ``json.loads``; the ``get_json``
fallback exists only for clients exposing no raw getter. Calling ``get_json``
after a raw GET returned ``None`` issued a *second* identical GET on every
miss (the JSON helper reads through ``get``), doubling broker round trips on
the coldest, most common path. In-process fakes only -- no Valkey, no sleeps.
"""

import pytest

from src.core.database.cache import decorators as dec
from src.core.database.cache import operations as ops
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import reset_flight_state_internal


class CountingClient:
    """Mirror the real client: ``get_json`` reads through ``get``."""

    def __init__(self):
        self.gets = 0

    def get(self, key):
        self.gets += 1
        return None

    def get_json(self, key):
        return self.get(key)

    def set_json(self, key, value, ttl=None):
        return True

    def delete(self, *keys):
        return len(keys)


@pytest.fixture(autouse=True)
def _isolate_cache_state():
    _mem_cache.clear()
    reset_flight_state_internal()
    yield
    _mem_cache.clear()
    reset_flight_state_internal()


def test_cache_get_miss_reads_shared_tier_once(monkeypatch):
    client = CountingClient()
    monkeypatch.setattr(ops, "get_client", lambda: client)
    monkeypatch.setattr(ops, "is_available", lambda: True)

    assert ops.cache_get("perf:miss") is None
    assert client.gets == 1, "a cache miss issued more than one shared GET"


def test_cached_miss_reads_shared_tier_once(monkeypatch):
    client = CountingClient()
    monkeypatch.setattr(dec, "get_client", lambda: client)
    monkeypatch.setattr(dec, "is_available", lambda: True)

    @dec.cached(ttl=60, prefix="perf_miss")
    def load(n):
        return {"n": n}

    assert load(1) == {"n": 1}
    # One read resolves the miss; the write afterwards is a SET, not a GET.
    assert client.gets == 1, "a @cached miss issued more than one shared GET"
