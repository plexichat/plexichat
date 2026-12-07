"""An exact-key invalidation must not SCAN the whole shared keyspace.

``invalidate_pattern`` used to always call ``client.keys(pattern)``, which walks
the entire shared keyspace with SCAN even when the pattern has no glob
metacharacters and can only match a single key. Every worker paid that walk on
each per-user / per-server / per-session invalidation, and a key a sibling
worker wrote after the cursor passed its slot could survive the invalidation.
An exact pattern now goes straight to DEL; these tests pin that no scan
happens, the deletion still lands, and wildcard patterns keep the scan path.
"""

import fnmatch

import pytest

from src.core.database.cache import operations
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit


class _RecordingBroker:
    """In-process Valkey stand-in that records how invalidation resolves keys."""

    def __init__(self, store):
        self.store = dict(store)
        self.keys_calls = []
        self.delete_calls = []

    def keys(self, pattern):
        self.keys_calls.append(pattern)
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed


@pytest.fixture(autouse=True)
def _isolate_mem_tier():
    _mem_cache.clear()
    yield
    _mem_cache.clear()


def _wire(monkeypatch, broker):
    monkeypatch.setattr(operations, "get_client", lambda: broker)
    monkeypatch.setattr(operations, "is_available", lambda: True)


def test_exact_pattern_deletes_without_scanning(monkeypatch):
    broker = _RecordingBroker({"tenant:42:profile": "v", "tenant:420:profile": "v"})
    _wire(monkeypatch, broker)
    mem_cache_set("tenant:42:profile", "v", 60)
    mem_cache_set("tenant:420:profile", "v", 60)

    removed = operations.invalidate_pattern("tenant:42:profile")

    # No keyspace walk: the exact key is deleted directly.
    assert broker.keys_calls == []
    assert broker.delete_calls == [("tenant:42:profile",)]
    assert broker.store == {"tenant:420:profile": "v"}
    assert mem_cache_get("tenant:42:profile") is None
    assert mem_cache_get("tenant:420:profile") == "v"
    assert removed == 2  # one shared key, one local L1 key


def test_wildcard_pattern_still_scans(monkeypatch):
    broker = _RecordingBroker({"tenant:42:a": 1, "tenant:42:b": 2, "other:1": 3})
    _wire(monkeypatch, broker)

    removed = operations.invalidate_pattern("tenant:42:*")

    assert broker.keys_calls == ["tenant:42:*"]
    assert broker.store == {"other:1": 3}
    assert removed == 2


def test_exact_pattern_broker_failure_keeps_local_copy(monkeypatch):
    class _FailingBroker(_RecordingBroker):
        def delete(self, *keys):
            self.delete_calls.append(tuple(keys))
            raise ValkeyOperationError("broker unavailable")

    broker = _FailingBroker({"tenant:42:profile": "v"})
    _wire(monkeypatch, broker)
    mem_cache_set("tenant:42:profile", "v", 60)

    assert operations.invalidate_pattern("tenant:42:profile") == 0
    assert broker.delete_calls == [("tenant:42:profile",)]
    # Fail closed: local ownership is kept so the delete can be retried.
    assert mem_cache_get("tenant:42:profile") == "v"
