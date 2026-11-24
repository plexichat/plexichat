"""Cold misses of the user server-list cache must coalesce (stampede).

``ServerOpsMixin.get_servers`` is the ``@cached(ttl=15, prefix="user_servers")``
tier resolved on every server-list hydration. Its loader is an expensive
aggregate: a correlated count subquery per server plus a batched member-count
prime. It has no single-flight, so N concurrent cold misses for the same
``(user_id, limit)`` key each re-run that aggregate independently -- a
thundering herd exactly where the cache exists to avoid one.

This module pins the fix with a call counter + barrier: N concurrent cold
callers must collapse to one authoritative load.
"""

from __future__ import annotations

import threading
import time

import pytest

from src.core.database.cache import decorators
from src.core.database.cache.decorators import reset_flight_state_internal
from src.core.servers.manager.server_ops import ServerOpsMixin

pytestmark = pytest.mark.unit

_N = 12
_UID = 987654321


class _FakeDB:
    """Block the first loader call until every worker has piled in."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.entered = threading.Event()
        self.gate = threading.Event()

    def fetch_all(self, query, params):
        self.calls.append((query, params))
        self.entered.set()
        self.gate.wait(timeout=5)
        return []


class _FakeManager:
    def __init__(self) -> None:
        self._db = _FakeDB()


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)


@pytest.fixture(autouse=True)
def _clean_flights():
    reset_flight_state_internal()
    yield
    reset_flight_state_internal()


def test_user_servers_cold_miss_coalesces(offline):
    mgr = _FakeManager()
    barrier = threading.Barrier(_N)
    results = []
    errors = []

    def worker():
        barrier.wait()
        try:
            results.append(ServerOpsMixin.get_servers(mgr, _UID, 100))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, name=f"sf-{i}") for i in range(_N)
    ]
    for t in threads:
        t.start()

    # The leader is now inside fetch_all; give every other caller time to reach
    # the cold-miss path (pre-fix: stacked in fetch_all, post-fix: waiting on
    # the shared flight) before releasing the leader.
    assert mgr._db.entered.wait(timeout=5)
    time.sleep(0.5)
    mgr._db.gate.set()
    for t in threads:
        t.join(timeout=5)

    assert not errors, errors
    assert len(results) == _N
    assert all(r == [] for r in results)
    assert len(mgr._db.calls) == 1, (
        "concurrent cold misses recomputed the user_servers aggregate "
        f"{len(mgr._db.calls)} times (expected 1)"
    )
