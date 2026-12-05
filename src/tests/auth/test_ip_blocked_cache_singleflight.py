"""Concurrent cold ``is_ip_blocked`` verdicts collapse to one DB-backed check.

``IpBlacklistMixin.is_ip_blocked`` memoises the per-IP verdict for 300s behind
the shared ``@cached`` tier, and the IP-blocking middleware runs it on every
request. Every block/unblock invalidates ``ip_blocked:*`` (and the TTL expires
every 300s), so on the resulting cold miss every concurrent request for the
same IP used to re-run both blind-index hashes and the ``auth_ip_blacklist``
SELECT itself -- a stampede of identical verdict computations per worker.

The verdict cache must coalesce those concurrent cold misses into a single
computation (single-flight, keyed by the canonical per-IP cache key), the same
discipline the ``token_verify`` / ``has_perm`` verdict caches carry. Distinct
IPs keep distinct keys and are never merged.

In-process stubs only: Valkey is forced off so every caller sees the same
process-local cold key, and contention is coordinated with threading
primitives -- no network and no sleeps.
"""

from __future__ import annotations

import ast
import threading
from pathlib import Path

import pytest

from src.core.auth.managers.ip_blacklist import IpBlacklistMixin
from src.core.database import invalidate_pattern
from src.core.database.cache import decorators
from src.core.database.cache.decorators import reset_flight_state_internal

pytestmark = pytest.mark.auth

_IP = "203.0.113.77"
_OTHER_IP = "203.0.113.78"
_N_CALLERS = 12


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)
    invalidate_pattern("ip_blocked:*")
    reset_flight_state_internal()
    yield
    invalidate_pattern("ip_blocked:*")
    reset_flight_state_internal()


class _Crypto:
    def fast_blind_index(self, value, context):  # noqa: ARG002 - stub
        return f"idx:{value}"

    def legacy_fast_blind_index(self, value, context):  # noqa: ARG002 - stub
        return f"legacy:{value}"


class _DB:
    """Counting ``fetch_one`` whose first entry is held at a gate.

    The gate keeps the single-flight leader inside the authoritative read
    while the remaining callers pile onto the same cold key, so an
    uncoalesced implementation deterministically records one SELECT per
    caller instead of racing the cache fill.
    """

    def __init__(self, *, blocked: bool = True) -> None:
        self._blocked = blocked
        self.calls = 0
        self._lock = threading.Lock()
        self.started = threading.Event()
        self.release = threading.Event()

    def fetch_one(self, sql, params=()):  # noqa: ARG002 - stub
        with self._lock:
            self.calls += 1
        self.started.set()
        assert self.release.wait(timeout=5), "test gate was never released"
        return {"expires_at": None} if self._blocked else None


def _make_mixin(db: _DB) -> IpBlacklistMixin:
    mixin = object.__new__(IpBlacklistMixin)
    mixin._db = db
    mixin.crypto = _Crypto()
    mixin._get_timestamp = lambda: 1_000_000
    return mixin


def test_concurrent_cold_ip_block_verdicts_coalesce_to_one_db_check() -> None:
    db = _DB(blocked=True)
    mixin = _make_mixin(db)
    barrier = threading.Barrier(_N_CALLERS)
    entered = 0
    entered_lock = threading.Lock()
    all_entered = threading.Event()
    results: list[bool] = []
    errors: list[BaseException] = []

    def worker() -> None:
        nonlocal entered
        try:
            barrier.wait(timeout=5)
            with entered_lock:
                entered += 1
                if entered == _N_CALLERS:
                    all_entered.set()
            results.append(mixin.is_ip_blocked(_IP))
        except BaseException as exc:  # noqa: BLE001 - collected and asserted
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(_N_CALLERS)]
    for thread in threads:
        thread.start()
    try:
        assert db.started.wait(timeout=5), "leader never entered the DB read"
        assert all_entered.wait(timeout=5), "not all callers reached the gate"
    finally:
        db.release.set()
    for thread in threads:
        thread.join(timeout=5)

    assert errors == []
    assert results == [True] * _N_CALLERS
    assert db.calls == 1, f"expected 1 DB-backed verdict check, got {db.calls}"


def test_distinct_ips_are_not_merged_by_single_flight() -> None:
    db = _DB(blocked=False)
    db.release.set()  # no contention gate needed for the sequential calls
    mixin = _make_mixin(db)

    assert mixin.is_ip_blocked(_IP) is False
    assert mixin.is_ip_blocked(_OTHER_IP) is False
    # One authoritative read per distinct canonical IP key.
    assert db.calls == 2
    # A warm repeat is served from the cache, not the DB.
    assert mixin.is_ip_blocked(_IP) is False
    assert db.calls == 2


def test_production_ip_block_verdict_carries_single_flight() -> None:
    """Pin the decorator flag the committed-tree verdict guard requires."""
    source = (
        Path(__file__).resolve().parents[2]
        / "core/auth/managers/ip_blacklist.py"
    ).read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != "is_ip_blocked":
            continue
        for deco in node.decorator_list:
            if not (
                isinstance(deco, ast.Call)
                and getattr(deco.func, "id", None) == "cached"
            ):
                continue
            kwargs = {
                kw.arg: kw.value.value
                if isinstance(kw.value, ast.Constant)
                else None
                for kw in deco.keywords
            }
            assert kwargs.get("ttl") == 300
            assert kwargs.get("single_flight") is True
            return
    raise AssertionError("is_ip_blocked @cached decorator not found")
