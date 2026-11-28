"""Bounded cross-worker single-flight for the shared reaction-body cache.

In-process stubs only: the fake backend keeps values and claims in memory and
contention is coordinated with ``asyncio`` primitives -- no real Valkey, no
network and no sleeps. Two properties are pinned here: the production
``reaction_read_api`` cache carries ``cross_worker_flight=True`` on its
cold-miss path (alongside its process-local single-flight and bounded SWR),
and N concurrent cold misses collapse to one computation whose result every
worker reuses, while a worker that cannot take the claim still computes a real
value (fail closed; at least one result is always produced).
"""

from __future__ import annotations

import ast
import asyncio
import subprocess
from pathlib import Path

import pytest

from src.core.database.cache import base, decorators
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import (
    _CROSS_WORKER_CLAIM_TTL_SECONDS,
    _CROSS_WORKER_WAIT_TIMEOUT_SECONDS,
    _L1_MAX_TTL_SECONDS,
    _SWR_MAX_STALE_SECONDS,
    reset_cache_stats_internal,
    reset_flight_state_internal,
)

pytestmark = [pytest.mark.unit, pytest.mark.api, pytest.mark.timeout(60)]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/api/routes/reactions.py"


def _git_show_head(path: str) -> str | None:
    proc = subprocess.run(
        ["git", "show", f"HEAD:{path}"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
    )
    return proc.stdout if proc.returncode == 0 else None


def _target_source() -> str:
    # Committed tree is authoritative when a .git is present; a packed
    # committed checkout has no .git, so read the file it was built from.
    blob = _git_show_head(_TARGET)
    return (
        blob if blob is not None else (_REPO_ROOT / _TARGET).read_text(encoding="utf-8")
    )


def _load_reactions_kwargs() -> dict:
    tree = ast.parse(_target_source())
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        if node.name != "_load_reactions":
            continue
        for deco in node.decorator_list:
            if (
                isinstance(deco, ast.Call)
                and getattr(deco.func, "id", None) == "cached"
            ):
                return {
                    kw.arg: (
                        kw.value.value
                        if isinstance(kw.value, ast.Constant)
                        else ast.unparse(kw.value)
                    )
                    for kw in deco.keywords
                }
    raise AssertionError("_load_reactions @cached decorator not found")


def _module_constants() -> dict:
    constants: dict = {}
    for node in ast.parse(_target_source()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if (
                isinstance(target, ast.Name)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, (int, float))
            ):
                constants[target.id] = node.value.value
    return constants


def test_production_reaction_cache_is_cross_worker_single_flight() -> None:
    """The hot body cache, not just its page sibling, is guarded fleet-wide."""
    kwargs = _load_reactions_kwargs()
    assert kwargs.get("prefix") == "_REACTION_READ_PREFIX"
    assert kwargs.get("ttl") == "_REACTION_READ_CACHE_TTL"
    assert kwargs.get("l1_ttl") == "_REACTION_READ_L1_TTL"
    assert kwargs.get("stale_ttl") == "_REACTION_READ_STALE_TTL"
    key_builder = kwargs.get("key_builder", "")
    assert key_builder.startswith("authenticated_cache_key(")
    assert "_REACTION_READ_PREFIX" in key_builder
    # Keep the existing process-local coordination and bounded SWR ...
    assert kwargs.get("single_flight") is True
    assert kwargs.get("stale_while_revalidate") is True
    # ... and add the fleet-wide claim so other workers cannot stampede.
    assert kwargs.get("cross_worker_flight") is True

    constants = _module_constants()
    assert constants.get("_REACTION_READ_STALE_TTL", 0) >= 1
    assert constants.get("_REACTION_READ_STALE_TTL", 0) <= _SWR_MAX_STALE_SECONDS
    assert constants.get("_REACTION_READ_L1_TTL", 0) >= 1
    assert constants.get("_REACTION_READ_L1_TTL", 0) <= _L1_MAX_TTL_SECONDS


class _FakeBackend:
    """Value tier plus a token-guarded claim; no socket and no sleeping."""

    def __init__(self, *, refuse_claim: bool = False) -> None:
        self.store: dict = {}
        self._claim = asyncio.Lock()
        self.refuse_claim = refuse_claim
        self.claim_count = 0
        self.release_count = 0

    def get(self, key):
        return self.store.get(key)

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.store[key] = value

    async def aacquire_lock(self, key, timeout=None, lock_timeout=None):
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        self.claim_count += 1
        if self.refuse_claim:
            return None
        await self._claim.acquire()
        return "token"

    async def arelease_lock(self, key, token):
        assert token == "token"
        self.release_count += 1
        if self._claim.locked():
            self._claim.release()
        return True


def _wire(monkeypatch, backend: _FakeBackend) -> None:
    monkeypatch.setattr(decorators, "get_client", lambda: backend)
    monkeypatch.setattr(decorators, "is_available", lambda: True)


@pytest.fixture(autouse=True)
def _isolate():
    def _clear() -> None:
        _mem_cache.clear()
        base._mem_cache_sizes.clear()
        base._mem_cache_total_bytes = 0
        reset_cache_stats_internal()
        reset_flight_state_internal()

    _clear()
    yield
    _clear()


@pytest.mark.asyncio
async def test_concurrent_cold_misses_compute_once_and_reuse(monkeypatch) -> None:
    """A hot-key expiry across N workers produces one expensive recompute."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    computes: list[str] = []
    started = asyncio.Event()
    gate = asyncio.Event()

    # Process-local single-flight is deliberately omitted from this probe: each
    # concurrent task models a different worker, whose in-process flight table
    # would be distinct anyway. The shared claim must be the thing that collapses
    # them. Production keeps single-flight for within-worker bursts (asserted
    # above) and adds the claim for the fleet.
    @decorators.cached(
        ttl=10,
        prefix="reaction_read_api_probe",
        l1_ttl=2,
        stale_while_revalidate=True,
        stale_ttl=3,
        cross_worker_flight=True,
    )
    async def load_body(key: str) -> dict:
        computes.append(key)
        started.set()
        await gate.wait()
        return {"pills": [{"emoji": "ok", "count": 1}], "key": key}

    tasks = [asyncio.create_task(load_body("msg:42:viewer:7")) for _ in range(8)]
    await started.wait()
    gate.set()
    results = await asyncio.gather(*tasks)

    assert len(computes) == 1
    assert backend.claim_count == 8
    assert backend.release_count == 8
    assert len(backend.store) == 1
    assert results[0]["pills"] == [{"emoji": "ok", "count": 1}]
    assert results[7] == results[0]


@pytest.mark.asyncio
async def test_claim_refusal_fails_closed_to_direct_compute(monkeypatch) -> None:
    """If the owner lock cannot be acquired, every worker still gets a value."""
    backend = _FakeBackend(refuse_claim=True)
    _wire(monkeypatch, backend)
    computes: list[str] = []

    @decorators.cached(
        ttl=10,
        prefix="reaction_read_api_fallback_probe",
        l1_ttl=2,
        stale_while_revalidate=True,
        stale_ttl=3,
        cross_worker_flight=True,
    )
    async def load_body(key: str) -> dict:
        computes.append(key)
        return {"pills": [{"emoji": "ok", "count": len(computes)}], "key": key}

    keys = [f"msg:{i}:viewer:3" for i in range(5)]
    results = await asyncio.gather(*(load_body(key) for key in keys))

    assert computes == keys
    assert backend.claim_count == 5
    assert backend.release_count == 0
    assert [r["key"] for r in results] == keys
    assert all(r["pills"] and isinstance(r["pills"][0]["count"], int) for r in results)
    assert len(backend.store) == 5
    assert all(
        isinstance(value["pills"][0]["count"], int) for value in backend.store.values()
    )
