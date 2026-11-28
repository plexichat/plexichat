"""REGRESSION: key-cap pruning must SCAN incrementally, not walk the broker.

``ValkeyStorage._maybe_enforce_key_cap`` used to call ``client.keys()``, which
the real client implements as an unbounded SCAN cursor loop over the entire
shared keyspace. On a growing multi-node namespace every throttled prune
monopolised the broker. The prune now walks a bounded number of SCAN pages per
tick and carries the unfinished cursor to the next tick, so no key is skipped.
Assertions are scalar/attribute-based with an in-process stub: no real Valkey,
no sleeps and no timing.
"""

from __future__ import annotations

import asyncio

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = pytest.mark.unit

TOTAL_KEYS = 5000


class _PagedValkey:
    """In-process stub exposing a cursor-based ``keys_page``.

    The key list never shrinks during the walk, so visiting every key across
    ticks is exactly the no-key-loss invariant under test.
    """

    def __init__(self, total: int) -> None:
        self.keys = [f"ratelimit:principal:{i}" for i in range(total)]
        self.scan_calls = 0
        self.keys_returned = 0
        self.seen: set[str] = set()

    def keys_page(self, cursor, pattern, count):
        self.scan_calls += 1
        start = int(cursor)
        batch = self.keys[start : start + count]
        next_cursor = start + count if start + count < len(self.keys) else 0
        self.keys_returned += len(batch)
        self.seen.update(batch)
        return next_cursor, list(batch)

    # The legacy full-keyspace primitive must NOT be used once a cursor page
    # is available.
    def keys(self, pattern):
        raise AssertionError("full-keyspace keys() must not be used by cap prune")

    def set_json(self, key, state, ttl=None):
        return None

    def ttl(self, key):
        return 86400

    def delete(self, *keys):
        return 0


class _AsyncPagedValkey(_PagedValkey):
    async def akeys_page(self, cursor, pattern, count):
        return self.keys_page(cursor, pattern, count)

    async def akeys(self, pattern):
        raise AssertionError("full-keyspace akeys() must not be used by cap prune")

    async def aset_json(self, key, state, ttl=None):
        return None

    async def attl(self, key):
        return 86400

    async def adelete(self, *keys):
        return 0


def _wire(monkeypatch, client):
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)
    monkeypatch.setattr(ValkeyStorage, "_CAP_CHECK_INTERVAL", 0)
    monkeypatch.setattr(ValkeyStorage, "MAX_BUCKET_KEYS", TOTAL_KEYS * 2)


def test_scan_is_bounded_per_tick_and_cursor_is_carried(monkeypatch):
    client = _PagedValkey(TOTAL_KEYS)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    storage._maybe_enforce_key_cap(client)

    assert client.scan_calls == ValkeyStorage._CAP_SCAN_PAGES_PER_TICK
    assert client.keys_returned <= (
        ValkeyStorage._CAP_SCAN_PAGES_PER_TICK * ValkeyStorage._CAP_SCAN_PAGE_COUNT
    )
    assert storage._cap_scan_cursor != 0
    assert len(client.seen) == client.keys_returned


def test_cursor_resume_visits_every_key_without_loss(monkeypatch):
    client = _PagedValkey(TOTAL_KEYS)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    storage._maybe_enforce_key_cap(client)
    seen = set(client.seen)
    ticks = 1
    while storage._cap_scan_cursor != 0 and ticks < TOTAL_KEYS:
        client.seen.clear()
        storage._maybe_enforce_key_cap(client)
        seen.update(client.seen)
        ticks += 1

    assert storage._cap_scan_cursor == 0
    assert seen == set(client.keys)
    assert ticks > 1  # the walk really spanned multiple ticks


def test_async_scan_is_bounded_per_tick_and_resumes(monkeypatch):
    client = _AsyncPagedValkey(TOTAL_KEYS)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    asyncio.run(storage._amaybe_enforce_key_cap(client))

    assert client.scan_calls == ValkeyStorage._CAP_SCAN_PAGES_PER_TICK
    assert client.keys_returned <= (
        ValkeyStorage._CAP_SCAN_PAGES_PER_TICK * ValkeyStorage._CAP_SCAN_PAGE_COUNT
    )
    assert storage._cap_scan_cursor != 0

    seen = set(client.seen)
    ticks = 0
    while storage._cap_scan_cursor != 0 and ticks < TOTAL_KEYS:
        client.seen.clear()
        asyncio.run(storage._amaybe_enforce_key_cap(client))
        seen.update(client.seen)
        ticks += 1

    assert storage._cap_scan_cursor == 0
    assert seen == set(client.keys)
    assert ticks > 1
