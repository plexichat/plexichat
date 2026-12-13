"""A failed namespace broker delete must not drop local L1 ownership.

``invalidate_pattern`` used to call ``clear_local_and_bump(pattern)`` -- which
drops the in-process L1 entries -- BEFORE issuing the authoritative Valkey
delete. A cached read rehydrates a local miss from Valkey, so when the broker
delete failed the shared copy stayed live while local state was gone: the very
next read resurrected a value the caller had already asked to invalidate.
Local eviction is now conditional on broker success, mirroring the
base-service/session/lease release paths already hardened for multi-node
scaling. Stubs are in-process only -- no live Valkey and no sleeps.
"""

import fnmatch

import pytest

from src.core.database.cache import decorators, operations
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit

PATTERN = "scaled_inv:*"
KEY = "scaled_inv:42"


class _StubBroker:
    """In-process Valkey stand-in; ``ok`` gates whether delete succeeds."""

    def __init__(self, store, ok=False):
        self.store = dict(store)
        self.ok = ok
        self.fail_on_call = None  # 1-based delete call index to fail, if set
        self.delete_calls = []
        self.get_json_calls = []

    def keys(self, pattern):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    def get_json(self, key):
        self.get_json_calls.append(key)
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.store[key] = value

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
        if (
            self.fail_on_call is not None
            and len(self.delete_calls) == self.fail_on_call
        ):
            raise ValkeyOperationError("broker unavailable")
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
    client = _StubBroker({KEY: "stale"})
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    _mem_cache.clear()
    yield client
    _mem_cache.clear()


def _wire_decorated_read(monkeypatch, client):
    """A decorated L1 read that would rehydrate from the shared copy on a miss."""
    monkeypatch.setattr(decorators, "get_client", lambda: client)
    monkeypatch.setattr(decorators, "is_available", lambda: True)
    computed = []

    @decorators.cached(
        ttl=60, l1_ttl=30, prefix="scaled_inv_probe", key_builder=lambda: KEY
    )
    def load():
        computed.append(1)
        return "fresh-from-source"

    return load, computed


def test_failed_broker_delete_keeps_local_l1_ownership(broker):
    mem_cache_set(KEY, "stale", 60)
    assert mem_cache_get(KEY) == "stale"

    removed = operations.invalidate_pattern(PATTERN)

    # Authoritative delete was attempted and failed; shared copy is untouched.
    assert removed == 0
    assert len(broker.delete_calls) == 1
    assert broker.delete_calls[0] == (KEY,)
    assert broker.store[KEY] == "stale"
    # Local ownership is retained so the delete can be retried; no divergence.
    assert mem_cache_get(KEY) == "stale"


def test_successful_retry_then_drops_local_l1(broker):
    mem_cache_set(KEY, "stale", 60)

    operations.invalidate_pattern(PATTERN)
    assert mem_cache_get(KEY) == "stale"

    broker.ok = True
    removed = operations.invalidate_pattern(PATTERN)

    assert removed == 2  # one shared key, one local L1 key
    assert len(broker.delete_calls) == 2
    assert KEY not in broker.store
    assert mem_cache_get(KEY) is None


def test_partially_landed_invalidation_drops_only_landed_local_state(
    monkeypatch, broker
):
    # Bounded chunks: the first DEL chunk lands, the second fails. The
    # landed keys' shared copies are gone for good, so their local state
    # must be dropped even though the batch as a whole reports failure --
    # otherwise a local-only L1 copy (no shared-backed mark to trigger the
    # definitive-miss eviction in cache_get) keeps serving the invalidated
    # value. The failed chunk's key keeps L1 so a retry can finish.
    monkeypatch.setattr(operations, "_INVALIDATE_DELETE_BATCH", 2)
    broker.ok = True
    broker.fail_on_call = 2
    broker.store.clear()
    broker.store.update(
        {"scaled_inv:1": "one", "scaled_inv:2": "two", "scaled_inv:3": "three"}
    )
    for key in ("scaled_inv:1", "scaled_inv:2", "scaled_inv:3"):
        mem_cache_set(key, broker.store[key], 60)
    # k1 carries an earlier shared-backed mark; k2 is local-only in L1.
    operations._mark_shared_backed("scaled_inv:1")

    removed = operations.invalidate_pattern(PATTERN)

    assert removed == 0  # the batch still reports failure, fail closed
    assert set(broker.store) == {"scaled_inv:3"}
    # Landed chunk: provenance and L1 dropped locally too.
    assert mem_cache_get("scaled_inv:1") is None
    assert not operations._is_shared_backed("scaled_inv:1")
    assert mem_cache_get("scaled_inv:2") is None
    assert operations.cache_get("scaled_inv:2") is None
    # Failed chunk: shared copy and local ownership both retained.
    assert mem_cache_get("scaled_inv:3") == "three"

    # A retry now completes the invalidation.
    broker.fail_on_call = None
    assert operations.invalidate_pattern(PATTERN) >= 1
    assert broker.store == {}
    assert mem_cache_get("scaled_inv:3") is None


def test_failed_delete_does_not_rehydrate_l1_from_shared_copy(monkeypatch, broker):
    load, computed = _wire_decorated_read(monkeypatch, broker)
    mem_cache_set(KEY, "stale", 60)
    assert load() == "stale"
    assert len(computed) == 0
    gets_before = len(broker.get_json_calls)

    operations.invalidate_pattern(PATTERN)

    # With the fix the local entry was never dropped, so the read stays a
    # pure L1 hit: it neither recomputes nor consults the still-live shared
    # copy that would have rehydrated a stale value under the old ordering.
    assert mem_cache_get(KEY) == "stale"
    assert broker.store[KEY] == "stale"
    assert load() == "stale"
    assert len(computed) == 0
    assert len(broker.get_json_calls) == gets_before
