"""A failed single-key broker delete must not drop local L1 ownership.

``cache_delete`` used to drop the in-process L1 entry (``mem_cache_delete``)
unconditionally -- even when the authoritative Valkey ``delete`` failed. A
decorated read rehydrates a local miss from Valkey, so a failed broker delete
that left the shared copy live while local state was gone let the very next
read resurrect the value the caller had asked to invalidate. Local eviction is
now conditional on broker success, mirroring the invalidate_pattern /
base-service / avatar / icon paths already hardened for multi-node scaling.
Stubs are in-process only -- no live Valkey and no sleeps.
"""

import pytest

from src.core.database.cache import decorators, operations
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit

KEY = "scaled_single_inv:42"


class _StubBroker:
    """In-process Valkey stand-in; ``ok`` gates whether delete succeeds."""

    def __init__(self, store, ok=False):
        self.store = dict(store)
        self.ok = ok
        self.delete_calls = []
        self.get_json_calls = []

    def get(self, key):
        self.get_json_calls.append(key)
        return self.store.get(key)

    def get_json(self, key):
        self.get_json_calls.append(key)
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.store[key] = value

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
        if not self.ok:
            raise ValkeyOperationError("broker unavailable")
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed


@pytest.fixture
def broker(monkeypatch):
    client = _StubBroker({KEY: "stale"}, ok=False)
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    _mem_cache.clear()
    yield client
    _mem_cache.clear()


def test_failed_broker_delete_keeps_local_l1(broker):
    mem_cache_set(KEY, "stale", 60)
    assert mem_cache_get(KEY) == "stale"

    removed = operations.cache_delete(KEY)

    # Authoritative delete was attempted and failed; shared copy is untouched.
    assert removed is False
    assert broker.delete_calls == [(KEY,)]
    assert broker.store[KEY] == "stale"
    # Local ownership is retained so the delete can be retried; no divergence.
    assert mem_cache_get(KEY) == "stale"


def test_successful_retry_drops_local_l1(broker):
    mem_cache_set(KEY, "stale", 60)

    assert operations.cache_delete(KEY) is False
    assert mem_cache_get(KEY) == "stale"

    broker.ok = True
    removed = operations.cache_delete(KEY)

    assert removed is True
    assert broker.delete_calls == [(KEY,), (KEY,)]
    assert KEY not in broker.store
    assert mem_cache_get(KEY) is None


def test_failed_delete_does_not_rehydrate_l1_from_shared_copy(monkeypatch, broker):
    monkeypatch.setattr(decorators, "get_client", lambda: broker)
    monkeypatch.setattr(decorators, "is_available", lambda: True)
    computed = []

    @decorators.cached(
        ttl=60, l1_ttl=30, prefix="scaled_single_probe", key_builder=lambda: KEY
    )
    def load():
        computed.append(1)
        return "fresh-from-source"

    mem_cache_set(KEY, "stale", 60)
    assert load() == "stale"
    assert len(computed) == 0
    gets_before = len(broker.get_json_calls)

    operations.cache_delete(KEY)

    # The local entry was never dropped, so the read stays a pure L1 hit: it
    # neither recomputes nor consults the still-live shared copy that would
    # have rehydrated a stale value under the old ordering.
    assert mem_cache_get(KEY) == "stale"
    assert broker.store[KEY] == "stale"
    assert load() == "stale"
    assert len(computed) == 0
    assert len(broker.get_json_calls) == gets_before


def test_no_broker_tier_drops_local_l1(monkeypatch):
    monkeypatch.setattr(operations, "get_client", lambda: None)
    monkeypatch.setattr(operations, "is_available", lambda: False)
    _mem_cache.clear()
    mem_cache_set(KEY, "stale", 60)

    assert operations.cache_delete(KEY) is True
    assert mem_cache_get(KEY) is None
    _mem_cache.clear()
