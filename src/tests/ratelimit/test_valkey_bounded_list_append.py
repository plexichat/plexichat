"""Shared bucket list appends must be bounded at a module ceiling.

``add_to_list``/``aadd_to_list`` mutate a JSON list field of the SHARED
``ratelimit:<key>`` bucket that every sibling worker reads back. The old code
trimmed only to the caller-supplied ``max_size``, which any peer with
cache-write access controls; a huge value (or 0/negative, where ``lst[-0:]``
keeps the entire list) let one worker grow the shared key without bound while
every reader fetched and parsed it. The append now clamps to a module ceiling
and fails closed on an invalid size.

Fully in-process: no real Valkey, network, or sleeps.
"""

from typing import Any, Dict, List, Optional

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.storage import ValkeyStorage
from src.core.ratelimit.storage.valkey import MAX_BUCKET_LIST_ITEMS


class _StubClient:
    """Minimal in-memory stand-in for the shared Valkey bucket store."""

    def __init__(self) -> None:
        self.data: Dict[str, Dict[str, Any]] = {}
        self.reads = 0
        self.writes = 0

    def acquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        return "token"

    def release_lock(self, key: str, token: str) -> None:
        assert token == "token"

    def get_json(self, key: str) -> Optional[Dict[str, Any]]:
        self.reads += 1
        value = self.data.get(key)
        return dict(value) if value is not None else None

    def set_json(self, key: str, state: Dict[str, Any], ttl: Any = None) -> None:
        self.writes += 1
        self.data[key] = dict(state)

    # Key-cap prune is a best-effort no-op with an empty keyspace.
    def keys(self, pattern: str) -> List[str]:
        return []

    def ttl(self, key: str) -> int:
        return 86400

    def delete(self, *keys: str) -> int:
        return 0

    async def aacquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        return "token"

    async def arelease_lock(self, key: str, token: str) -> None:
        assert token == "token"

    async def aget_json(self, key: str) -> Optional[Dict[str, Any]]:
        return self.get_json(key)

    async def aset_json(self, key: str, state: Dict[str, Any], ttl: Any = None) -> None:
        self.set_json(key, state, ttl)

    async def akeys(self, pattern: str = "*") -> List[str]:
        return []

    async def attl(self, key: str) -> int:
        return 86400

    async def adelete(self, *keys: str) -> int:
        return 0


def _wire(monkeypatch: pytest.MonkeyPatch, client: _StubClient) -> None:
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)


def _stored_list(client: _StubClient) -> List[Any]:
    assert len(client.data) == 1
    return next(iter(client.data.values()))["items"]


def test_oversized_max_size_is_clamped_to_module_ceiling(monkeypatch):
    client = _StubClient()
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    # One peer tries to grow the shared list without bound.
    for i in range(MAX_BUCKET_LIST_ITEMS + 50):
        assert storage.add_to_list("shared:key", "items", i, max_size=10**9) == min(
            i + 1, MAX_BUCKET_LIST_ITEMS
        )

    stored = _stored_list(client)
    assert len(stored) == MAX_BUCKET_LIST_ITEMS
    # Tail semantics are preserved: the newest items win.
    assert stored == list(range(50, MAX_BUCKET_LIST_ITEMS + 50))


@pytest.mark.parametrize("bad_max_size", [0, -1, "abc", None, float("inf")])
def test_invalid_max_size_fails_closed_without_touching_shared_key(
    monkeypatch, bad_max_size
):
    client = _StubClient()
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    assert storage.add_to_list("shared:key", "items", 1, max_size=bad_max_size) == 0
    assert client.data == {}
    assert client.reads == 0
    assert client.writes == 0


def test_normal_append_semantics_unchanged(monkeypatch):
    client = _StubClient()
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    sizes = [
        storage.add_to_list("shared:key", "items", i, max_size=3) for i in range(7)
    ]

    assert sizes == [1, 2, 3, 3, 3, 3, 3]
    assert _stored_list(client) == [4, 5, 6]


@pytest.mark.asyncio
async def test_async_oversized_max_size_is_clamped(monkeypatch):
    client = _StubClient()
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    for i in range(MAX_BUCKET_LIST_ITEMS + 20):
        assert await storage.aadd_to_list(
            "shared:key", "items", i, max_size=10**9
        ) == min(i + 1, MAX_BUCKET_LIST_ITEMS)

    assert len(_stored_list(client)) == MAX_BUCKET_LIST_ITEMS


@pytest.mark.asyncio
async def test_async_invalid_max_size_fails_closed(monkeypatch):
    client = _StubClient()
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    assert await storage.aadd_to_list("shared:key", "items", 1, max_size=0) == 0
    assert client.data == {}
    assert client.writes == 0
