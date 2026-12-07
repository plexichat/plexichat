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
        # Real SCAN cursors come back as strings, and the client rejects an
        # int -- returning an int here is what let the original int-cursor bug
        # pass this suite while it raised on every live broker.
        next_cursor = str(start + count) if start + count < len(self.keys) else "0"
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


class _CursorRecordingValkey(_PagedValkey):
    """Records every cursor the prune hands to the client."""

    def __init__(self, total: int) -> None:
        super().__init__(total)
        self.cursors: list[object] = []

    def keys_page(self, cursor, pattern, count):
        self.cursors.append(cursor)
        return super().keys_page(cursor, pattern, count)


def test_cursor_handed_to_the_client_is_never_an_int(monkeypatch):
    """REGRESSION: glide's ``scan()`` rejects an int cursor.

    The prune initialised its cursor to ``0``, so the first ``keys_page`` call
    passed an int straight to ``client.scan(...)``, which raised
    ``Unsupported argument type: <class 'int'>``. The best-effort wrapper hid
    it, so cap pruning never ran on a real broker. Every cursor the prune
    passes must be the bytes/string form SCAN itself returns.
    """
    client = _CursorRecordingValkey(TOTAL_KEYS)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    storage._maybe_enforce_key_cap(client)

    assert client.cursors, "cap prune never paged the keyspace"
    for cursor in client.cursors:
        assert isinstance(cursor, (bytes, str)), (
            f"SCAN cursor must be bytes/str, got {type(cursor).__name__}"
        )
    assert client.cursors[0] in (b"0", "0")


def test_scan_is_bounded_per_tick_and_cursor_is_carried(monkeypatch):
    client = _PagedValkey(TOTAL_KEYS)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    storage._maybe_enforce_key_cap(client)

    assert client.scan_calls == ValkeyStorage._CAP_SCAN_PAGES_PER_TICK
    assert client.keys_returned <= (
        ValkeyStorage._CAP_SCAN_PAGES_PER_TICK * ValkeyStorage._CAP_SCAN_PAGE_COUNT
    )
    assert not ValkeyStorage._scan_cursor_done(storage._cap_scan_cursor)
    assert len(client.seen) == client.keys_returned


def test_cursor_resume_visits_every_key_without_loss(monkeypatch):
    client = _PagedValkey(TOTAL_KEYS)
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    storage._maybe_enforce_key_cap(client)
    seen = set(client.seen)
    ticks = 1
    while not ValkeyStorage._scan_cursor_done(storage._cap_scan_cursor) and (
        ticks < TOTAL_KEYS
    ):
        client.seen.clear()
        storage._maybe_enforce_key_cap(client)
        seen.update(client.seen)
        ticks += 1

    assert ValkeyStorage._scan_cursor_done(storage._cap_scan_cursor)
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
    assert not ValkeyStorage._scan_cursor_done(storage._cap_scan_cursor)

    seen = set(client.seen)
    ticks = 0
    while not ValkeyStorage._scan_cursor_done(storage._cap_scan_cursor) and (
        ticks < TOTAL_KEYS
    ):
        client.seen.clear()
        asyncio.run(storage._amaybe_enforce_key_cap(client))
        seen.update(client.seen)
        ticks += 1

    assert ValkeyStorage._scan_cursor_done(storage._cap_scan_cursor)
    assert seen == set(client.keys)
    assert ticks > 1


# A cap larger than one bounded tick (8 pages x 200 keys = 1600) is the
# production shape: the shared keyspace never fits in a single scan tick. The
# old check compared that one tick's page count against the cap, so with the
# 50000 default it could never trip and the cap was silently unenforced on any
# real (paged) client. The prune must use the running total of the scan cycle.
OVER_CAP_TOTAL = 5200
OVER_CAP_LIMIT = 5000


class _OverCapPagedValkey(_PagedValkey):
    """Paged stub that records evictions and actually shrinks on delete."""

    def __init__(self, total: int) -> None:
        super().__init__(total)
        self.deleted: list[str] = []

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.keys:
                self.keys.remove(key)
                self.deleted.append(key)
                removed += 1
        return removed


class _AsyncOverCapPagedValkey(_AsyncPagedValkey):
    def __init__(self, total: int) -> None:
        super().__init__(total)
        self.deleted: list[str] = []

    async def adelete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.keys:
                self.keys.remove(key)
                self.deleted.append(key)
                removed += 1
        return removed


def _wire_over_cap(monkeypatch, client):
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)
    monkeypatch.setattr(ValkeyStorage, "_CAP_CHECK_INTERVAL", 0)
    monkeypatch.setattr(ValkeyStorage, "MAX_BUCKET_KEYS", OVER_CAP_LIMIT)


def test_paged_keyspace_over_cap_is_pruned_across_ticks(monkeypatch):
    """REGRESSION: the cap must trip even when one tick cannot see it all."""
    client = _OverCapPagedValkey(OVER_CAP_TOTAL)
    _wire_over_cap(monkeypatch, client)
    storage = ValkeyStorage()

    for _ in range(6):
        storage._maybe_enforce_key_cap(client)

    assert client.deleted, "a keyspace over the cap was never pruned"
    assert len(client.keys) == OVER_CAP_LIMIT


def test_async_paged_keyspace_over_cap_is_pruned_across_ticks(monkeypatch):
    client = _AsyncOverCapPagedValkey(OVER_CAP_TOTAL)
    _wire_over_cap(monkeypatch, client)
    storage = ValkeyStorage()

    for _ in range(6):
        asyncio.run(storage._amaybe_enforce_key_cap(client))

    assert client.deleted, "a keyspace over the cap was never pruned"
    assert len(client.keys) == OVER_CAP_LIMIT
