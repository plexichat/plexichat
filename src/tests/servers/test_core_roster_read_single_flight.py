"""Cold misses of the core roster-page cache must coalesce (stampede).

``MemberOpsMixin._get_members_cached`` is the ``@cached(ttl=20,
prefix="srv_roster")`` tier behind ``get_members``. Presence, gateway fan-out,
websocket handlers and REST all page the same server roster many times in a
single request, so its two heavy queries (roster rows + role rows) are exactly
the aggregate a short-TTL cache exists to run once. It has no single-flight,
so N concurrent cold misses for the same credential/server/page key each
re-run that aggregate independently -- a thundering herd on the hottest member
read.

This module pins the fix with a call counter + barrier: N concurrent cold
callers must collapse to one authoritative roster load. The authorization gate
stays outside the cache and still runs on every call.
"""

from __future__ import annotations

import threading
import time

import pytest

from src.core.database import cache as cache_pkg
from src.core.database.cache import decorators
from src.core.database.cache.base import mem_cache_clear_pattern
from src.core.database.cache.decorators import reset_flight_state_internal
from src.core.servers.manager.member_ops import MemberOpsMixin, _ROSTER_CACHE_PREFIX

pytestmark = pytest.mark.unit

_N = 12
_UID = 424242
_SID = 5


def _member_row(mid, uid):
    return {
        "id": mid,
        "server_id": _SID,
        "user_id": uid,
        "nickname": "before",
        "joined_at": 1,
        "updated_at": 1,
        "muted": 0,
        "deafened": 0,
        "inviter_id": None,
        "timeout_until": None,
        "timeout_reason": None,
        "is_temporary": 0,
    }


class _BlockingDB:
    """Gate the first roster query until every worker has piled in."""

    def __init__(self) -> None:
        self.roster_calls = 0
        self._calls_lock = threading.Lock()
        self.entered = threading.Event()
        self.gate = threading.Event()

    def fetch_one(self, sql, params):
        # Authorization gate: always a member, never cached.
        return {"1": 1} if "srv_members" in sql and "SELECT 1" in sql else None

    def fetch_all(self, sql, params):
        if "srv_members" in sql and "srv_member_roles" not in sql:
            with self._calls_lock:
                self.roster_calls += 1
            self.entered.set()
            self.gate.wait(timeout=5)
            return [_member_row(10, _UID)]
        if "srv_member_roles" in sql:
            return []
        return []


class _FakeManager(MemberOpsMixin):
    def __init__(self, db) -> None:
        self._db = db


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)
    if hasattr(cache_pkg, "operations"):
        monkeypatch.setattr(cache_pkg.operations, "get_client", lambda: None)


@pytest.fixture(autouse=True)
def _clean_state():
    reset_flight_state_internal()
    mem_cache_clear_pattern(f"{_ROSTER_CACHE_PREFIX}:*")
    yield
    reset_flight_state_internal()
    mem_cache_clear_pattern(f"{_ROSTER_CACHE_PREFIX}:*")


def test_roster_cold_miss_coalesces(offline):
    db = _BlockingDB()
    mgr = _FakeManager(db)
    barrier = threading.Barrier(_N)
    results = []
    errors = []

    def worker():
        barrier.wait()
        try:
            results.append(mgr.get_members(_UID, _SID))
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, name=f"roster-sf-{i}") for i in range(_N)
    ]
    for t in threads:
        t.start()

    # The leader is inside fetch_all; give every other caller time to reach the
    # cold-miss path (pre-fix: stacked in fetch_all, post-fix: waiting on the
    # shared flight) before releasing the leader.
    assert db.entered.wait(timeout=5)
    time.sleep(0.5)
    db.gate.set()
    for t in threads:
        t.join(timeout=5)

    assert not errors, errors
    assert len(results) == _N
    assert all(len(r) == 1 for r in results)
    assert db.roster_calls == 1, (
        "concurrent cold misses recomputed the srv_roster aggregate "
        f"{db.roster_calls} times (expected 1)"
    )
