"""A failed broker checksum delete must not drop the route's local L1.

The avatar/icon route caches checksum/absent/initials verdicts in process and
keeps the authoritative checksum in Valkey (``user_avatar_checksum:<id>`` /
``server_icon_checksum:<id>``). ``_invalidate_*`` used to pop the local tiers
BEFORE issuing the shared delete. ``invalidate_pattern`` fails closed -- on a
broker error it leaves the shared copy live and reports no removal -- so the
very next GET saw a local miss, rehydrated the stale checksum from Valkey and
served ``304 Not Modified`` for an avatar/icon the caller had invalidated.

Local eviction is now conditional on the shared delete succeeding, mirroring
the invalidate_pattern/session/base-service fail-closed paths. Stubs are
in-process only -- no live Valkey and no sleeps.
"""

import pytest

from src.api.routes.avatars import storage
from src.core.database.cache import operations
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit

USER_KEY = "user_avatar_checksum:42"
ICON_KEY = "server_icon_checksum:7"


class _StubBroker:
    """In-process Valkey stand-in; ``ok`` gates whether delete succeeds."""

    def __init__(self, store, ok=False):
        self.store = dict(store)
        self.ok = ok
        self.delete_calls = []
        self.get_calls = []

    def keys(self, pattern):
        return [k for k in self.store if k == pattern]

    def get_bin(self, key):
        self.get_calls.append(key)
        return self.store.get(key)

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
    client = _StubBroker({USER_KEY: "stale", ICON_KEY: "stale"})
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    monkeypatch.setattr("src.core.database.valkey_available", lambda: True)
    for cache, key in (
        (storage._avatar_checksum_cache, 42),
        (storage._avatar_absent_cache, 42),
        (storage._icon_checksum_cache, 7),
    ):
        cache.pop(key, None)
    yield client
    for cache, key in (
        (storage._avatar_checksum_cache, 42),
        (storage._avatar_absent_cache, 42),
        (storage._icon_checksum_cache, 7),
    ):
        cache.pop(key, None)


def _read_checksum_like_route(broker, uid, shared_key):
    """The route GET: local L1 hit, else rehydrate from the shared checksum."""
    checksum = storage._avatar_checksum_cache.get(uid)
    if not checksum:
        checksum = broker.get_bin(shared_key)
        if checksum:
            storage._cache_set_checksum(storage._avatar_checksum_cache, uid, checksum)
    return checksum


def test_failed_broker_delete_keeps_local_avatar_l1(broker):
    storage._avatar_checksum_cache[42] = "stale"

    storage._invalidate_user_avatar_cache(42)

    # The authoritative delete was attempted and failed; shared copy untouched.
    assert broker.delete_calls == [(USER_KEY,)]
    assert broker.store[USER_KEY] == "stale"
    # Local ownership is retained so the next GET is a pure L1 hit -- it cannot
    # consult (and rehydrate from) the still-live shared checksum.
    assert storage._avatar_checksum_cache.get(42) == "stale"
    assert _read_checksum_like_route(broker, 42, USER_KEY) == "stale"
    assert broker.get_calls == []

    # A successful retry is what finally drops local L1.
    broker.ok = True
    storage._invalidate_user_avatar_cache(42)
    assert USER_KEY not in broker.store
    assert 42 not in storage._avatar_checksum_cache


def test_failed_broker_delete_keeps_local_icon_l1(broker):
    storage._icon_checksum_cache[7] = "stale"

    storage._invalidate_server_icon_cache(7)

    assert broker.delete_calls == [(ICON_KEY,)]
    assert broker.store[ICON_KEY] == "stale"
    assert storage._icon_checksum_cache.get(7) == "stale"


def test_no_broker_still_drops_local_l1(monkeypatch):
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    monkeypatch.setattr(operations, "is_available", lambda: False)
    monkeypatch.setattr(operations, "get_client", lambda: None)
    storage._avatar_checksum_cache[42] = "stale"
    storage._avatar_absent_cache[42] = True

    storage._invalidate_user_avatar_cache(42)

    # With no shared tier to reconcile, local eviction remains unconditional.
    assert 42 not in storage._avatar_checksum_cache
    assert 42 not in storage._avatar_absent_cache
