"""Bounded cross-worker single-flight for the shared message-page cache.

In-process stubs only: the fake backend keeps values and claims in memory and
contention is coordinated with ``asyncio`` primitives -- no real Valkey, no
network and no sleeps. Two properties are pinned here: the production
``messages_api`` cache carries ``cross_worker_flight=True`` on its cold-miss
path, and N concurrent cold misses collapse to one computation whose result
every worker reuses, while a worker that cannot take the claim still computes
a real value (fail closed; at least one result is always produced).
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
    reset_cache_stats_internal,
    reset_flight_state_internal,
)

pytestmark = [pytest.mark.unit, pytest.mark.api, pytest.mark.timeout(60)]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/api/routes/messages/messages_list.py"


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


def _get_channel_messages_kwargs() -> dict:
    tree = ast.parse(_target_source())
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef):
            continue
        if node.name != "get_channel_messages":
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
    raise AssertionError("get_channel_messages @cached decorator not found")


def test_production_message_page_cache_is_cross_worker_single_flight() -> None:
    """The expensive shared page cache, not just its sibling, is guarded."""
    kwargs = _get_channel_messages_kwargs()
    assert kwargs.get("prefix") == "messages_api"
    assert kwargs.get("ttl") == 10
    key_builder = kwargs.get("key_builder", "")
    assert key_builder.startswith("authenticated_cache_key(")
    assert "messages_api" in key_builder
    assert kwargs.get("cross_worker_flight") is True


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

    @decorators.cached(
        ttl=10,
        prefix="messages_api_probe",
        cross_worker_flight=True,
    )
    async def load_page(key: str) -> dict:
        computes.append(key)
        started.set()
        await gate.wait()
        return {"page": [1, 2, 3], "key": key}

    tasks = [asyncio.create_task(load_page("chan:42:cred:7")) for _ in range(8)]
    await started.wait()
    gate.set()
    results = await asyncio.gather(*tasks)

    assert len(computes) == 1
    assert backend.claim_count == 8
    assert backend.release_count == 8
    assert len(backend.store) == 1
    assert results[0]["page"] == [1, 2, 3]
    assert results[7] == results[0]


@pytest.mark.asyncio
async def test_claim_refusal_fails_closed_to_direct_compute(monkeypatch) -> None:
    """If the owner lock cannot be acquired, every worker still gets a value."""
    backend = _FakeBackend(refuse_claim=True)
    _wire(monkeypatch, backend)
    computes: list[int] = []

    @decorators.cached(
        ttl=10,
        prefix="messages_api_fallback_probe",
        cross_worker_flight=True,
    )
    async def load_page(key: str) -> dict:
        computes.append(len(computes) + 1)
        return {"page": [computes[-1]], "key": key}

    keys = [f"chan:{i}:cred:3" for i in range(5)]
    results = await asyncio.gather(*(load_page(key) for key in keys))

    assert len(computes) == 5
    assert backend.claim_count == 5
    assert backend.release_count == 0
    assert [r["key"] for r in results] == keys
    assert all(r["page"] and isinstance(r["page"][0], int) for r in results)
    assert len(backend.store) == 5
    assert all(isinstance(value["page"][0], int) for value in backend.store.values())
