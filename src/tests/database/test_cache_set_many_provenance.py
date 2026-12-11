"""Cross-worker provenance for ``cache_set_many`` (the bulk write path).

``cache_set`` records shared-backed provenance so a definitive shared miss
evicts this worker's stale L1 copy instead of serving it. The bulk twin
``cache_set_many`` -- whose successful writes are mirrored into L1 by its
callers (e.g. ``get_user_profiles_bulk`` seeds L1 before the batched shared
write) -- recorded nothing, so a sibling worker's invalidation of a
bulk-written key kept being served from L1 on this worker until L1 expiry.
Successful chunks must mark their keys; a failed chunk must not (its caller
falls back to local-only L1 mirroring, which keeps the legacy fall-through).
"""

import fnmatch
import json

import pytest

from src.core.database.cache import operations
from src.core.database.cache.base import mem_cache_get, mem_cache_set
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = [pytest.mark.unit]


@pytest.fixture(autouse=True)
def _clear_state():
    from src.core.database.cache.base import _mem_cache

    _mem_cache.clear()
    operations._shared_backed_keys.clear()
    yield
    _mem_cache.clear()
    operations._shared_backed_keys.clear()


class FakeValkey:
    """Shared-tier stand-in with the Lua EVAL used by ``cache_set_many``."""

    def __init__(self, fail_on_call=None):
        self.store = {}
        self.eval_calls = []
        self.fail_on_call = fail_on_call  # 1-based EVAL call index to fail

    def get_json(self, key):
        return self.store.get(key)

    def delete(self, *keys):
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    def keys(self, pattern):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls.append(list(keys or []))
        if self.fail_on_call is not None and len(self.eval_calls) == self.fail_on_call:
            raise ValkeyOperationError("broker rejected EVAL")
        args = list(args or [])
        for i, key in enumerate(keys or []):
            self.store[key] = json.loads(args[2 * i])
        return len(keys or [])


@pytest.fixture
def valkey_on(monkeypatch):
    client = FakeValkey()
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    return client


def test_successful_set_many_marks_keys_for_sibling_invalidation(valkey_on):
    items = [("user_profile:1", {"id": 1}), ("user_profile:2", {"id": 2})]
    assert operations.cache_set_many(items, ttl=300) is True
    # Callers mirror successful bulk writes into L1 themselves
    # (get_user_profiles_bulk seeds L1 before the batched shared write).
    for key, value in items:
        mem_cache_set(key, value, 60)

    # Sibling worker invalidates the shared copies; it cannot reach our L1.
    valkey_on.delete("user_profile:1", "user_profile:2")

    # Provenance from cache_set_many: definitive shared miss evicts L1
    # instead of serving the sibling-invalidated profiles.
    assert operations.cache_get("user_profile:1") is None
    assert mem_cache_get("user_profile:1") is None
    assert operations.cache_get("user_profile:2") is None
    assert mem_cache_get("user_profile:2") is None


def test_failed_set_many_keeps_local_only_fallback(monkeypatch):
    client = FakeValkey(fail_on_call=1)
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)

    assert operations.cache_set_many([("k", "v")], ttl=30) is False
    # Caller fallback (retrieval path): local-only L1 mirror on failure.
    mem_cache_set("k", "v", 30)

    # The write never landed shared, so a healthy shared tier's miss must
    # keep serving the local-only fallback (legacy fall-through).
    assert operations.cache_get("k") == "v"


def test_set_many_marks_only_landed_chunks(monkeypatch):
    monkeypatch.setattr(operations, "_SET_MANY_BATCH", 2)
    client = FakeValkey(fail_on_call=2)
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)

    items = [("k:1", 1), ("k:2", 2), ("k:3", 3)]
    assert operations.cache_set_many(items, ttl=30) is False
    # Landed chunk is shared-backed; the failed chunk's key is not.
    assert set(client.store) == {"k:1", "k:2"}

    for key, value in items:
        mem_cache_set(key, value, 30)
    client.delete("k:1", "k:2", "k:3")

    assert operations.cache_get("k:1") is None  # landed + invalidated: evict
    assert mem_cache_get("k:1") is None
    assert operations.cache_get("k:3") == 3  # never landed: fallback served


def test_failed_set_many_clears_stale_provenance_for_fallback(monkeypatch):
    # An earlier shared-backed era left a provenance mark whose L1 copy has
    # since expired; the mark outlives the copy (FIFO registry).
    good = FakeValkey()
    monkeypatch.setattr(operations, "get_client", lambda: good)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    assert operations.cache_set_many([("k", "old")], ttl=30) is True
    assert operations._is_shared_backed("k")

    # The broker now rejects the rewrite: the caller's fallback mirror is a
    # local-only copy that never reached the shared tier, exactly like a
    # failed cache_set / decorator _store write, so the stale mark must go.
    bad = FakeValkey(fail_on_call=1)
    monkeypatch.setattr(operations, "get_client", lambda: bad)
    assert operations.cache_set_many([("k", "new")], ttl=30) is False
    mem_cache_set("k", "new", 30)
    assert not operations._is_shared_backed("k")

    # Healthy tier, definitive miss: legacy fall-through serves the
    # local-only fallback instead of evicting it on the stale mark.
    assert operations.cache_get("k") == "new"


def test_partially_failed_set_many_clears_unlanded_keys_marks(monkeypatch):
    monkeypatch.setattr(operations, "_SET_MANY_BATCH", 2)
    operations._mark_shared_backed("k:3")  # stale mark from an earlier era
    client = FakeValkey(fail_on_call=2)
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)

    items = [("k:1", 1), ("k:2", 2), ("k:3", 3)]
    assert operations.cache_set_many(items, ttl=30) is False
    # Landed chunk stays marked; the failed chunk's stale mark is cleared.
    assert operations._is_shared_backed("k:1")
    assert operations._is_shared_backed("k:2")
    assert not operations._is_shared_backed("k:3")

    for key, value in items:
        mem_cache_set(key, value, 30)
    client.delete("k:1", "k:2", "k:3")

    assert operations.cache_get("k:1") is None  # landed + invalidated: evict
    assert mem_cache_get("k:1") is None
    assert operations.cache_get("k:3") == 3  # never landed: fallback served


def test_unavailable_set_many_clears_stale_provenance(monkeypatch):
    operations._mark_shared_backed("k")
    monkeypatch.setattr(operations, "get_client", lambda: None)
    monkeypatch.setattr(operations, "is_available", lambda: False)

    # No shared tier to land on: the caller mirrors locally only, so the
    # earlier mark (which would evict that copy on the next definitive
    # shared miss) must be dropped, as cache_set does when stored=False.
    assert operations.cache_set_many([("k", "v")], ttl=30) is False
    assert not operations._is_shared_backed("k")


def test_partially_failed_set_many_clears_mark_when_repeated_key_rewrite_unlanded(
    monkeypatch,
):
    # A key repeated across a chunk boundary: the first occurrence lands,
    # the rewrite in the failed chunk does not. The caller's fallback
    # mirror installs the LAST value, so provenance must follow the last
    # occurrence -- the earlier landed copy must not keep the key marked,
    # or the next definitive shared miss would evict the fresh local-only
    # rewrite on the strength of a superseded copy's mark.
    monkeypatch.setattr(operations, "_SET_MANY_BATCH", 2)
    client = FakeValkey(fail_on_call=2)
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)

    items = [("k", "old"), ("k:2", 2), ("k", "new")]
    assert operations.cache_set_many(items, ttl=30) is False
    # Shared tier holds only the first chunk (k=old); the k rewrite failed.
    assert client.store == {"k": "old", "k:2": 2}
    assert not operations._is_shared_backed("k")
    assert operations._is_shared_backed("k:2")

    for key, value in items:
        mem_cache_set(key, value, 30)
    client.delete("k", "k:2")

    # Definitive shared miss: the local-only rewrite is served (legacy
    # fall-through), while the landed sibling is evicted as shared-backed.
    assert operations.cache_get("k") == "new"
    assert operations.cache_get("k:2") is None
    assert mem_cache_get("k:2") is None
