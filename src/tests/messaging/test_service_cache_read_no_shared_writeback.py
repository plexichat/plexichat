"""Read path of the shared messaging cache must not write the shared tier.

``BaseService._cache_get`` is a READ. It used to warm a shared hit through
``_cache_set``, which re-issued SET with the full 60s TTL:

* the shared entry became a sliding window -- a hot key never expired, so a
  missed/raced invalidation served stale data fleet-wide forever;
* if a sibling worker invalidated the key between this worker's GET and the
  write-back, the value it had just deleted was resurrected with a fresh TTL.

It also issued a second identical GET on every miss (the bounded-decode
validation GET followed by ``cache_get``/``get_json``, which reads through
``get()``). The read path now reads the shared tier exactly once and warms
only the process-local mirror, whose lifetime stays capped at
``LOCAL_CACHE_TTL_SECONDS``.

All clients here are in-process fakes -- no live Valkey and no sleeps.
"""

import json
import time
from typing import Any, Dict, List, Optional, Tuple

import pytest

import src.core.database as db
from src.core.messaging.services.base import (
    LOCAL_CACHE_TTL_SECONDS,
    BaseService,
)

pytestmark = pytest.mark.unit

KEY = ("participants", 4242)
SHARED_KEY = f"msg_cache:BaseService:{KEY}"


class _Broker:
    """In-process shared-cache stand-in exposing the raw ``get`` the read uses."""

    def __init__(self) -> None:
        self.values: Dict[str, Any] = {}
        self.ttls: Dict[str, int] = {}
        self.get_calls: List[str] = []
        self.set_calls: List[Tuple[str, Any, int]] = []
        # Optional hook run between the GET returning its value and the
        # caller acting on it (models a sibling worker's invalidation landing
        # in that window).
        self.on_get: Optional[Any] = None

    def get(self, key: str) -> Any:
        self.get_calls.append(key)
        value = self.values.get(key)
        if self.on_get is not None:
            self.on_get()
        return value

    def set(self, key: str, value: Any, ttl: int = 0) -> bool:
        self.set_calls.append((key, value, ttl))
        self.values[key] = value
        self.ttls[key] = ttl
        return True

    def delete(self, key: str) -> bool:
        self.ttls.pop(key, None)
        return self.values.pop(key, None) is not None


@pytest.fixture()
def broker(monkeypatch):
    shared = _Broker()
    monkeypatch.setattr(db, "valkey_available", lambda: True)
    monkeypatch.setattr(db, "get_valkey_client", lambda: shared)
    monkeypatch.setattr(db, "cache_get", shared.get)
    monkeypatch.setattr(db, "cache_set", shared.set)
    monkeypatch.setattr(db, "cache_delete", shared.delete)
    return shared


def _service() -> BaseService:
    svc = object.__new__(BaseService)
    svc._cache = {}
    svc._cache_ttl = 60.0
    svc._local_cache_ttl = LOCAL_CACHE_TTL_SECONDS
    return svc


def test_shared_hit_does_not_rewrite_shared_entry(broker):
    """A hit must not re-arm the shared TTL (fixed TTL, not sliding)."""
    broker.values[SHARED_KEY] = json.dumps("granted")
    broker.ttls[SHARED_KEY] = 5

    assert _service()._cache_get(KEY) == "granted"

    assert broker.set_calls == []
    assert broker.ttls[SHARED_KEY] == 5
    assert broker.values[SHARED_KEY] == json.dumps("granted")


def test_invalidation_racing_a_hit_is_not_resurrected(broker):
    """A delete landing between GET and the local warm must stick."""
    broker.values[SHARED_KEY] = json.dumps("granted")

    def invalidate() -> None:
        broker.values.pop(SHARED_KEY, None)
        broker.ttls.pop(SHARED_KEY, None)

    broker.on_get = invalidate

    # The reader legitimately saw the value before the invalidation; its local
    # mirror is bounded to one second.
    assert _service()._cache_get(KEY) == "granted"
    # Pre-fix the read path's write-back re-created the just-deleted entry.
    assert SHARED_KEY not in broker.values


def test_miss_reads_shared_tier_once(broker):
    """A miss is one GET, not validation GET + get_json GET."""
    assert _service()._cache_get(KEY, default="MISS") == "MISS"
    assert broker.get_calls == [SHARED_KEY]


def test_local_hit_skips_shared_tier(broker):
    svc = _service()
    svc._cache[KEY] = ("granted", time.time() + 5)

    assert svc._cache_get(KEY) == "granted"
    assert broker.get_calls == []


def test_explicit_set_still_writes_shared(broker):
    """Only the read path changed: real writes keep publishing the value."""
    _service()._cache_set(KEY, "granted")

    assert broker.values[SHARED_KEY] == "granted"
    assert broker.ttls[SHARED_KEY] == 60
