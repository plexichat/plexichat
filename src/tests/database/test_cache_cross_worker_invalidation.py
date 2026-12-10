"""Cross-worker cache coherence for the operations tier (cache_get/cache_set).

A sibling worker's invalidation deletes the shared Valkey copy and its own
local copy; it cannot touch this process's L1. These tests simulate that
fleet topology in one process: the FakeValkey store is the SHARED tier, the
module ``_mem_cache`` is THIS worker's L1, and a sibling invalidation is
modelled by mutating only the shared store (never this worker's L1).
"""

import fnmatch

import pytest

from src.core.database.cache import operations
from src.core.database.cache.base import (
    mem_cache_delete,
    mem_cache_get,
    mem_cache_set,
)
from src.core.database.valkey_client import ValkeyOperationError


@pytest.fixture(autouse=True)
def _clear_state():
    from src.core.database.cache.base import _mem_cache

    _mem_cache.clear()
    operations._shared_backed_keys.clear()
    yield
    _mem_cache.clear()
    operations._shared_backed_keys.clear()


class FakeValkey:
    """Minimal shared-tier stand-in (no ``get``: the get_json branch is used)."""

    def __init__(self):
        self.store = {}
        self.deleted = []

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.store[key] = value

    def delete(self, *keys):
        self.deleted.extend(keys)
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    def keys(self, pattern):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    def mget_json(self, keys):
        return {k: self.store.get(k) for k in keys}


class BrokenSetValkey(FakeValkey):
    def set_json(self, key, value, ttl=None):
        raise ValkeyOperationError("boom")


@pytest.fixture
def valkey_on(monkeypatch):
    client = FakeValkey()
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    return client


def _use_client(monkeypatch, client):
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: client is not None)


def _sibling_delete(client, key):
    """Sibling worker invalidates: shared delete only (cannot reach our L1)."""
    client.delete(key)


def test_sibling_invalidation_not_served_from_l1(valkey_on):
    assert operations.cache_set("sess:1", {"user_id": 7}) is True
    assert mem_cache_get("sess:1") == {"user_id": 7}

    _sibling_delete(valkey_on, "sess:1")

    # Definitive shared miss + shared-backed provenance: the stale L1 copy
    # must be evicted, not served until its TTL expires.
    assert operations.cache_get("sess:1") is None
    assert mem_cache_get("sess:1") is None


def test_shared_hit_then_sibling_invalidation_not_served(valkey_on):
    valkey_on.store["k"] = {"source": "valkey"}
    mem_cache_set("k", {"source": "stale-mem"}, 60)
    assert operations.cache_get("k") == {"source": "valkey"}

    _sibling_delete(valkey_on, "k")

    assert operations.cache_get("k") is None
    assert mem_cache_get("k") is None


def test_local_only_entry_still_served_on_shared_miss(valkey_on):
    # No provenance record (direct L1 write, e.g. a write that never reached
    # the shared tier): legacy fall-through is preserved.
    mem_cache_set("local-only", "mem-value", 60)
    assert operations.cache_get("local-only") == "mem-value"


def test_fallback_written_entry_served_after_valkey_recovers(monkeypatch):
    _use_client(monkeypatch, BrokenSetValkey())
    assert operations.cache_set("k", 42) is True

    healthy = FakeValkey()  # recovered broker, key never landed there
    _use_client(monkeypatch, healthy)
    assert operations.cache_get("k") == 42


def test_cache_set_success_refreshes_l1(valkey_on, monkeypatch):
    mem_cache_set("k", "old", 60)
    assert operations.cache_set("k", "new") is True
    assert mem_cache_get("k") == "new"

    # Broker drops right after the write: L1 serves the NEW value, not "old".
    _use_client(monkeypatch, None)
    assert operations.cache_get("k") == "new"


def test_cache_get_many_evicts_shared_backed_after_sibling_delete(valkey_on):
    assert operations.cache_set("k", {"n": 1}) is True
    _sibling_delete(valkey_on, "k")

    assert operations.cache_get_many(["k"]) == {}
    assert mem_cache_get("k") is None
    # And a following single-key read agrees (no resurrection from L1).
    assert operations.cache_get("k") is None


def test_rewrite_after_sibling_invalidation_is_served(valkey_on):
    assert operations.cache_set("k", "v1") is True
    _sibling_delete(valkey_on, "k")
    assert operations.cache_get("k") is None

    # Sibling recomputes and republishes; this worker sees the fresh value.
    valkey_on.store["k"] = "v2"
    assert operations.cache_get("k") == "v2"
    mem_cache_delete("k")

    _sibling_delete(valkey_on, "k")
    assert operations.cache_get("k") is None


def test_own_delete_clears_provenance(valkey_on):
    assert operations.cache_set("k", "v1") is True
    assert operations.cache_delete("k") is True
    assert operations._is_shared_backed("k") is False
    assert operations.cache_get("k") is None


def test_cache_get_many_evicts_only_the_sibling_deleted_key(valkey_on):
    """Bulk reads evict the deleted shared-backed key, keep its siblings."""
    assert operations.cache_set("keep", {"n": 1}) is True
    assert operations.cache_set("gone", {"n": 2}) is True

    _sibling_delete(valkey_on, "gone")

    assert operations.cache_get_many(["keep", "gone", "never-seen"]) == {
        "keep": {"n": 1}
    }
    assert mem_cache_get("gone") is None
    assert mem_cache_get("keep") == {"n": 1}
    assert operations._is_shared_backed("gone") is False
    assert operations._is_shared_backed("keep") is True

    # A sibling republishes the key: the next bulk read sees and re-marks it,
    # so a second sibling invalidation evicts it again.
    valkey_on.store["gone"] = {"n": 3}
    assert operations.cache_get_many(["gone"]) == {"gone": {"n": 3}}
    assert operations._is_shared_backed("gone") is True

    _sibling_delete(valkey_on, "gone")
    assert operations.cache_get_many(["gone"]) == {}
    assert mem_cache_get("gone") is None


def test_sibling_pattern_invalidation_not_served_from_l1(valkey_on):
    """A sibling namespace wipe leaves this worker serving nothing stale."""
    assert operations.cache_set("sess:1", {"user_id": 1}) is True
    assert operations.cache_set("sess:2", {"user_id": 2}) is True
    assert operations.cache_set("other:1", {"user_id": 3}) is True

    # Sibling invalidates the whole namespace in the shared tier only.
    valkey_on.delete(*valkey_on.keys("sess:*"))

    assert operations.cache_get_many(["sess:1", "sess:2", "other:1"]) == {
        "other:1": {"user_id": 3}
    }
    assert mem_cache_get("sess:1") is None
    assert mem_cache_get("sess:2") is None
    assert mem_cache_get("other:1") == {"user_id": 3}  # untouched namespace
    assert operations.cache_get("sess:1") is None
