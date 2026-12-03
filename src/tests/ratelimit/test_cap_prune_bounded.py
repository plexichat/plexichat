"""REGRESSION: the Valkey key-cap prune is inspection- and DEL-bounded.

``ValkeyStorage._maybe_enforce_key_cap`` used to TTL-probe every key in the
cross-worker namespace and evict the excess with one ``DEL`` carrying every
victim. On a large shared keyspace that is a pass O(all keys) plus a broker
command that grows with the deployment. These tests drive the prune through
``set_bucket`` / ``aset_bucket`` with an in-process stub client and pin both
bounds: a bounded inspection prefix and bounded DEL chunks. No real Valkey
server, sleeps or network are involved.
"""

from __future__ import annotations

import asyncio

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = pytest.mark.unit

KEY_COUNT = 2000


class _StubClient:
    """Minimal in-process Valkey stand-in that records prune traffic."""

    def __init__(self, count: int) -> None:
        self.data = {f"ratelimit:principal:{i}": i for i in range(count)}
        self.ttl_calls = 0
        self.delete_batches: list[tuple[str, ...]] = []

    # -- sync primitives used by set_bucket + the prune ------------------
    def set_json(self, key: str, state: dict, ttl: int | None = None) -> None:
        self.data[key] = 1

    def keys(self, pattern: str) -> list[str]:
        return list(self.data)

    def ttl(self, key: str) -> int:
        self.ttl_calls += 1
        return 86400 + self.data[key]

    def delete(self, *keys: str) -> int:
        self.delete_batches.append(tuple(keys))
        for key in keys:
            self.data.pop(key, None)
        return len(keys)

    # -- async counterparts ---------------------------------------------
    async def aset_json(self, key, state, ttl=None):
        self.set_json(key, state, ttl)

    async def akeys(self, pattern="*"):
        return self.keys(pattern)

    async def attl(self, key):
        return self.ttl(key)

    async def adelete(self, *keys):
        return self.delete(*keys)


def _wire(monkeypatch, client):
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)
    monkeypatch.setattr(ValkeyStorage, "_CAP_CHECK_INTERVAL", 0)
    monkeypatch.setattr(ValkeyStorage, "MAX_BUCKET_KEYS", 4)


def _assert_bounded(client):
    # Inspection is capped regardless of namespace size.
    assert client.ttl_calls <= ValkeyStorage._CAP_PRUNE_INSPECT_LIMIT
    # The over-cap namespace is actually pruned, but each broker command is
    # bounded and the total evicted per pass is capped.
    assert client.delete_batches, "over-cap namespace was not pruned"
    assert all(
        len(batch) <= ValkeyStorage._CAP_PRUNE_DELETE_CHUNK
        for batch in client.delete_batches
    )
    assert sum(len(batch) for batch in client.delete_batches) == min(
        KEY_COUNT + 1 - ValkeyStorage.MAX_BUCKET_KEYS,
        ValkeyStorage._CAP_PRUNE_INSPECT_LIMIT,
    )


def test_sync_cap_prune_inspects_and_deletes_in_bounded_chunks(monkeypatch):
    client = _StubClient(KEY_COUNT)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()
    storage.set_bucket("user:1", {"tokens": 1}, ttl=60)
    _assert_bounded(client)


def test_async_cap_prune_inspects_and_deletes_in_bounded_chunks(monkeypatch):
    client = _StubClient(KEY_COUNT)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()
    asyncio.run(storage.aset_bucket("user:1", {"tokens": 1}, ttl=60))
    _assert_bounded(client)
