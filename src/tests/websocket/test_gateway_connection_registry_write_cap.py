"""The cross-worker connection registry is bounded on the WRITE side.

``gateway:connections:<uid>`` is a Valkey SET shared by every gateway worker:
each ``_valkey_register_connection`` SADDs a ``<worker>:<conn>`` member and
refreshes the whole-key 24h safety TTL. The ghost prune only runs on a COUNT
path, so a single large fan-out (or a peer writing the key directly) could grow
the SET without bound on every worker between counts. Registration now prunes
expired-lease ghosts from a bounded prefix and hard-caps the member count.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.api.websocket.session as session_module

pytestmark = pytest.mark.unit


class FakeValkey:
    """Minimal in-process Valkey double for the connection-registry keys."""

    def __init__(self, worker_id="node-B"):
        self.worker_id = worker_id
        self.sets = {}
        self.hashes = {}
        self.hgetall_calls = 0

    def sadd(self, key, value):
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.add(value)
        return len(bucket) - before

    def smembers(self, key):
        return set(self.sets.get(key, set()))

    def srem(self, key, *values):
        bucket = self.sets.get(key, set())
        removed = 0
        for value in values:
            if value in bucket:
                bucket.remove(value)
                removed += 1
        return removed

    def hset(self, key, field, value):
        self.hashes.setdefault(key, {})[field] = str(value)
        return 1

    def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    def hgetall(self, key):
        self.hgetall_calls += 1
        return dict(self.hashes.get(key, {}))

    def expire(self, key, ttl):
        return 1

    def incr(self, key):
        return 1

    def decr(self, key):
        return 1

    def delete(self, key):
        self.hashes.pop(key, None)
        self.sets.pop(key, None)
        return 1


class PagedValkey(FakeValkey):
    """Registry double exposing paged SSCAN like the production client."""

    def __init__(self, worker_id="node-B"):
        super().__init__(worker_id)
        self.scan_calls = 0
        self.smembers_calls = 0
        self.max_batch = 0

    def sscan(self, key, cursor=0, count=None, match=None):
        self.scan_calls += 1
        ordered = sorted(self.sets.get(key, set()))
        start = int(cursor)
        batch = ordered[start : start + count]
        self.max_batch = max(self.max_batch, len(batch))
        next_cursor = start + len(batch)
        if next_cursor >= len(ordered):
            next_cursor = 0
        return str(next_cursor), batch

    def smembers(self, key):
        self.smembers_calls += 1
        return super().smembers(key)


def _manager(monkeypatch, fake):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(session_module, "_now_ms", lambda: 10_000)
    return session_module.SessionManager()


def test_fanout_cannot_grow_registry_past_hard_cap(monkeypatch):
    fake = FakeValkey()
    sm = _manager(monkeypatch, fake)
    cap = session_module.MAX_GLOBAL_CONNECTIONS_PER_USER
    key = session_module.connection_registry_key(42)

    # A burst of registrations far larger than the cap, as one large fan-out
    # or a peer writing the shared key directly would produce.
    for i in range(cap * 2):
        sm._valkey_register_connection(42, f"conn-{i}")

    assert len(fake.sets[key]) <= cap


def test_registration_prunes_stale_leases_within_bounded_inspection(monkeypatch):
    fake = FakeValkey()
    sm = _manager(monkeypatch, fake)
    key = session_module.connection_registry_key(7)
    cap = session_module.MAX_CONNECTION_ORPHANS_PER_CHECK
    # Ghosts with no lease info: every inspected member is an orphan.
    fake.sets[key] = {f"dead-worker:c{i}" for i in range(cap + 5)}
    before = len(fake.sets[key])

    sm._valkey_register_connection(7, "fresh")

    assert "node-B:fresh" in fake.sets[key]
    assert len(fake.sets[key]) < before
    # Bounded write-side prune: at most `cap` lease inspections, not all members.
    assert fake.hgetall_calls <= cap
    assert len(fake.sets[key]) <= session_module.MAX_GLOBAL_CONNECTIONS_PER_USER


def test_cap_reserves_slot_for_incoming_member(monkeypatch):
    fake = FakeValkey()
    sm = _manager(monkeypatch, fake)
    cap = session_module.MAX_GLOBAL_CONNECTIONS_PER_USER
    key = session_module.connection_registry_key(5)

    for i in range(cap):
        sm._valkey_register_connection(5, f"c{i}")
    assert len(fake.sets[key]) == cap

    # One more registration evicts a surplus live member and keeps the cap.
    sm._valkey_register_connection(5, "c-new")
    assert len(fake.sets[key]) <= cap
    assert "node-B:c-new" in fake.sets[key]


def test_registration_reads_registry_with_bounded_scan(monkeypatch):
    """A peer-bloated registry is never materialised whole on the write path.

    ``_bound_connection_registry`` used to call SMEMBERS directly, so the very
    key this prune exists to bound was read into memory in full on every
    registration -- the count path's paged SSCAN never applied here.
    """
    fake = PagedValkey()
    sm = _manager(monkeypatch, fake)
    key = session_module.connection_registry_key(3)
    cap = session_module.MAX_GLOBAL_CONNECTIONS_PER_USER
    fake.sets[key] = {f"ghost-worker:g{i}" for i in range(cap * 4)}

    sm._valkey_register_connection(3, "fresh")

    assert "node-B:fresh" in fake.sets[key]
    assert fake.smembers_calls == 0
    assert fake.scan_calls <= session_module._CONNECTION_REGISTRY_SCAN_PAGES
    assert fake.max_batch <= session_module._CONNECTION_REGISTRY_SCAN_PAGE
