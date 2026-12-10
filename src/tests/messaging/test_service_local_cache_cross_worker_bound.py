"""Cross-worker bound for the process-local ``BaseService`` cache tier.

``BaseService._cache`` is an L0 mirror in front of the shared Valkey entry.
When worker A removes a participant it deletes the shared ``msg_cache:*`` key,
but it cannot reach worker B's in-process dict. B therefore kept serving its
warm ``is_participant`` verdict -- a True grant for a removed member -- for the
full 60s shared TTL.

The local mirror now expires after ``LOCAL_CACHE_TTL_SECONDS`` (1s, matching
the per-instance query cache) while the shared entry keeps the 60s TTL. These
tests drive two independent service instances against one in-process broker
stand-in, so the cross-worker delete and the surviving sibling mirror are both
exercised deterministically (no live Valkey, no sleeps).
"""

from typing import Any, Dict

import pytest

import src.core.database as db
from src.core.messaging.services.base import (
    LOCAL_CACHE_TTL_SECONDS,
    BaseService,
)

pytestmark = pytest.mark.unit

KEY = ("participants", 42)


class _Broker:
    """Minimal shared-cache stand-in shared by two 'workers'."""

    def __init__(self) -> None:
        self.values: Dict[str, Any] = {}
        self.ttls: Dict[str, int] = {}

    def get(self, key: str) -> Any:
        return self.values.get(key)

    def set(self, key: str, value: Any, ttl: int = 0) -> bool:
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
    monkeypatch.setattr(db, "get_valkey_client", lambda: None)
    monkeypatch.setattr(db, "cache_get", shared.get)
    monkeypatch.setattr(db, "cache_set", shared.set)
    monkeypatch.setattr(db, "cache_delete", shared.delete)
    return shared


@pytest.fixture()
def clock():
    now = {"seconds": 1_000_000.0}

    def read_ms() -> int:
        return int(now["seconds"] * 1000)

    return now, read_ms


def _worker(db: Any, clock) -> BaseService:
    service = BaseService(db)
    now, read_ms = clock
    # Instance attribute shadows the method: deterministic expiry checks.
    service._get_timestamp = read_ms  # type: ignore[method-assign]
    return service


def test_sibling_invalidation_is_bounded_by_local_ttl(db, broker, clock):
    """A shared delete from worker A must stop worker B's mirror within 1s."""
    worker_a = _worker(db, clock)
    worker_b = _worker(db, clock)
    now, _ = clock

    # Worker B resolves and caches the grant (local + shared).
    worker_b._cache_set(KEY, "granted")
    assert worker_b._cache_get(KEY) == "granted"
    shared_key = f"msg_cache:BaseService:{KEY}"
    assert broker.values[shared_key] == "granted"

    # Worker A removes the participant: shared key gone, B's mirror untouched.
    assert worker_a._cache_invalidate(KEY) is None
    assert shared_key not in broker.values
    assert KEY in worker_b._cache

    # Still inside the micro-cache window: a local hit is expected.
    now["seconds"] += LOCAL_CACHE_TTL_SECONDS / 2
    assert worker_b._cache_get(KEY) == "granted"

    # Past the local window (but far below the 60s shared TTL) the mirror must
    # expire and fall through to the now-empty shared tier. Pre-fix this
    # returned "granted" for the remaining ~59s.
    now["seconds"] += LOCAL_CACHE_TTL_SECONDS
    assert worker_b._cache_get(KEY) is None
    assert KEY not in worker_b._cache


def test_shared_tier_keeps_full_ttl(db, broker, clock):
    """Shortening the mirror must not shorten the shared entry's TTL."""
    worker = _worker(db, clock)
    worker._cache_set(KEY, "value")

    shared_key = f"msg_cache:BaseService:{KEY}"
    assert broker.ttls[shared_key] == int(worker._cache_ttl)
    assert worker._cache_ttl > LOCAL_CACHE_TTL_SECONDS


def test_local_expiry_rehydrates_from_shared_tier(db, broker, clock):
    """Expiring the mirror must fall back to the still-live shared entry."""
    worker = _worker(db, clock)
    now, _ = clock

    worker._cache_set(KEY, "value")
    now["seconds"] += LOCAL_CACHE_TTL_SECONDS + 0.1

    # Local entry is gone, shared entry is not: the read rehydrates it (and
    # refreshes the mirror) instead of turning a live value into a miss.
    assert worker._cache_get(KEY) == "value"
    assert KEY in worker._cache
