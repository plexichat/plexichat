"""Single-flight regression for the core message-list read cache.

``MessageRepository.get_by_conversation`` is the hottest shared cache key in
the messaging stack: every viewer of a channel reads the same latest-page key
(no per-credential partition), and the loader is a full indexed SQL scan of
``msg_messages``. Its 60s TTL re-expires while a busy channel is being read,
so an unguarded cold miss lets N concurrent readers run N identical queries --
a thundering herd on the database.

This pins the coalescing contract: N concurrent cold callers must collapse to
exactly one loader invocation, all of them receive the same rows, and the
next call is served from the warmed cache.
"""

import threading
import time

import pytest

from src.core.database.cache import base, decorators
from src.core.messaging.repositories.message import MessageRepository

pytestmark = [pytest.mark.messaging, pytest.mark.unit]

_N_CALLERS = 12
_CONVERSATION_ID = 424242


class _GatedDB:
    """Fake database whose one fetch blocks until the test opens the gate."""

    def __init__(self):
        self.fetch_all_calls = 0
        self._lock = threading.Lock()
        self.gate = threading.Event()

    def fetch_all(self, query, params=None):
        with self._lock:
            self.fetch_all_calls += 1
        self.gate.wait(timeout=5)
        return [{"id": 1, "conversation_id": _CONVERSATION_ID}]


@pytest.fixture(autouse=True)
def _isolate():
    """Offline, empty cache/flight state around the test."""

    def _clear():
        base._mem_cache.clear()
        base._mem_cache_sizes.clear()
        base._mem_cache_total_bytes = 0
        decorators.reset_cache_stats_internal()
        decorators.reset_flight_state_internal()

    _clear()
    yield
    _clear()


def test_concurrent_cold_misses_run_one_loader(monkeypatch):
    # No Valkey: the process-local tier is the only cache stage, so the test
    # measures the decorator's coalescing, not a shared-backend lock.
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)

    db = _GatedDB()
    repo = MessageRepository(db)
    barrier = threading.Barrier(_N_CALLERS)
    results = []
    errors = []

    def worker():
        try:
            barrier.wait()
            results.append(repo.get_by_conversation(_CONVERSATION_ID, limit=50))
        except Exception as exc:  # noqa: BLE001 - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(_N_CALLERS)]
    for t in threads:
        t.start()

    # Hold the loader open until every caller has had time to either enter it
    # (unguarded: the herd) or join the shared in-flight flight (guarded).
    deadline = time.time() + 3
    while time.time() < deadline and db.fetch_all_calls == 0:
        time.sleep(0.01)
    time.sleep(0.2)
    db.gate.set()
    for t in threads:
        t.join()

    assert errors == []
    assert db.fetch_all_calls == 1, (
        f"{_N_CALLERS} concurrent cold misses ran {db.fetch_all_calls} "
        "identical message-list queries instead of one"
    )
    assert results == [[{"id": 1, "conversation_id": _CONVERSATION_ID}]] * _N_CALLERS

    # The result was stored once and serves subsequent readers without a load.
    repo.get_by_conversation(_CONVERSATION_ID, limit=50)
    assert db.fetch_all_calls == 1
