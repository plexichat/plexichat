"""Cross-worker provenance for the ``@cached`` decorator write path.

``operations.cache_set`` / ``cache_set_many`` record shared-backed
provenance (``operations._shared_backed_keys``) so a definitive shared miss
evicts this worker's stale L1 copy after a sibling invalidation. The
``@cached`` decorator's ``_store`` wrote straight to the shared tier via
``set_json`` (and mirrored every value into L1, including shared-hit warms)
without recording anything, so for a decorator-written key a sibling
invalidation kept being served from L1 through ``cache_get`` until L1
expiry. ``_store`` must now mark keys whose value landed shared or was
read from shared, and clear the mark for a compute write that never
reached the shared tier (local-only fallback, mirroring ``cache_set``).
"""

import fnmatch

import pytest

from src.core.database.cache import decorators as dec
from src.core.database.cache import operations as ops
from src.core.database.cache.base import _mem_cache, mem_cache_get
from src.core.database.cache.decorators import reset_flight_state_internal
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = [pytest.mark.unit]


@pytest.fixture(autouse=True)
def _clear_state():
    _mem_cache.clear()
    ops._shared_backed_keys.clear()
    reset_flight_state_internal()
    yield
    _mem_cache.clear()
    ops._shared_backed_keys.clear()
    reset_flight_state_internal()


class FakeValkey:
    """Shared-tier stand-in (no raw ``get``: the ``get_json`` branch is used)."""

    def __init__(self, fail_set=False):
        self.store = {}
        self.fail_set = fail_set

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        if self.fail_set:
            raise ValkeyOperationError("broker rejected SET")
        self.store[key] = value

    def delete(self, *keys):
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    def keys(self, pattern):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]


def _use_client(monkeypatch, client):
    """Point both the decorator and operations tiers at the same fake."""
    monkeypatch.setattr(dec, "get_client", lambda: client)
    monkeypatch.setattr(dec, "is_available", lambda: client is not None)
    monkeypatch.setattr(ops, "get_client", lambda: client)
    monkeypatch.setattr(ops, "is_available", lambda: client is not None)


@dec.cached(ttl=60, key_builder=lambda n: f"prov:{n}")
def _load(n):
    return {"n": n}


def test_decorator_compute_write_marks_shared_backed(monkeypatch):
    client = FakeValkey()
    _use_client(monkeypatch, client)

    assert _load(1) == {"n": 1}
    # Compute write landed shared and mirrored into L1.
    assert client.store["prov:1"] == {"n": 1}
    assert mem_cache_get("prov:1") == {"n": 1}

    # Sibling worker invalidates the shared copy; it cannot reach our L1.
    client.delete("prov:1")

    # Provenance from _store: definitive shared miss evicts the L1 copy
    # instead of serving the sibling-invalidated value via cache_get.
    assert ops.cache_get("prov:1") is None
    assert mem_cache_get("prov:1") is None


def test_decorator_shared_hit_warm_marks_shared_backed(monkeypatch):
    client = FakeValkey()
    _use_client(monkeypatch, client)
    # A sibling worker already published this key to the shared tier.
    client.store["prov:2"] = {"n": 2}

    # Shared hit: _store(write_shared=False) only warms this worker's L1.
    assert _load(2) == {"n": 2}
    assert mem_cache_get("prov:2") == {"n": 2}

    client.delete("prov:2")

    assert ops.cache_get("prov:2") is None
    assert mem_cache_get("prov:2") is None


def test_decorator_failed_shared_write_clears_provenance(monkeypatch):
    healthy = FakeValkey()
    _use_client(monkeypatch, healthy)
    # Prior shared-backed write: the key carries a provenance mark.
    assert ops.cache_set("prov:9", {"old": 1}) is True
    assert ops._is_shared_backed("prov:9")

    # Broker now rejects the decorator's compute write: the result is a
    # local-only L1 fallback mirror, exactly like a failed cache_set.
    _use_client(monkeypatch, FakeValkey(fail_set=True))
    assert _load(9) == {"n": 9}
    assert mem_cache_get("prov:9") == {"n": 9}
    assert not ops._is_shared_backed("prov:9")

    # Broker recovers with the key never landed there: legacy fall-through
    # serves the local-only copy instead of evicting it.
    _use_client(monkeypatch, FakeValkey())
    assert ops.cache_get("prov:9") == {"n": 9}
