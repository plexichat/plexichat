"""Cross-worker connection ghosts must expire when a worker crashes.

Regression for the multi-node gap where a crashed worker never runs its
clean-shutdown cleanup, leaving its ``<worker>:<conn>`` members in the global
``gateway:connections:<id>`` Valkey set. Sibling workers counted those ghosts as
live sockets, which both consumed the per-user connection cap and short-
circuited ``_dispatch_offline_presence`` -- rendering the user permanently
online on other nodes. Each connection now carries a bounded lease refreshed
by gateway heartbeats; stale leases are pruned on the next count.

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


def _manager(monkeypatch, fake):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    sm = session_module.SessionManager()
    assert sm.worker_id == "node-B"
    return sm


def test_crashed_worker_ghost_is_pruned_after_bounded_lease(monkeypatch):
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)

    # node-A registers a socket, then dies with no offline/disconnect event.
    t0 = 10_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    sm._valkey_register_connection(42, "conn-a")
    assert sm.get_user_connection_count(42) == 1

    # The lease was never refreshed: one ms past the bounded window the ghost
    # no longer counts toward the cap on this sibling node.
    deadline = t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    monkeypatch.setattr(session_module, "_now_ms", lambda: deadline + 1)
    assert sm.get_user_connection_count(42) == 0
    assert fake.sets.get(session_module.connection_registry_key(42), set()) == set()


def test_heartbeat_refreshed_lease_is_not_pruned(monkeypatch):
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)

    t0 = 20_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    sm._valkey_register_connection(7, "conn-live")

    # A heartbeat halfway through the window pushes the lease deadline out.
    mid = t0 + (session_module.CONNECTION_LEASE_TTL_S * 1000) // 2
    monkeypatch.setattr(session_module, "_now_ms", lambda: mid)
    sm._valkey_refresh_connection_lease(7, "conn-live")

    # Past the original deadline the refreshed connection is still live.
    deadline = t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    monkeypatch.setattr(session_module, "_now_ms", lambda: deadline + 1)
    assert sm.get_user_connection_count(7) == 1
    assert "node-B:conn-live" in fake.sets[session_module.connection_registry_key(7)]


def test_orphan_inspection_is_bounded(monkeypatch):
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)
    monkeypatch.setattr(session_module, "_now_ms", lambda: 30_000)

    key = session_module.connection_registry_key(9)
    cap = session_module.MAX_CONNECTION_ORPHANS_PER_CHECK
    fake.sets[key] = {f"ghost-worker:c{i}" for i in range(cap + 10)}
    # No info hashes at all: every inspected member is an orphan.
    assert sm.get_user_connection_count(9) == 10
    assert fake.hgetall_calls == cap
    assert len(fake.sets[key]) == 10


def test_lagging_worker_cannot_shorten_shared_lease(monkeypatch):
    """A lagging worker must not reset the shared lease high-water stamp.

    ``conn:<id>:info.expires_at`` is shared by every node that registers,
    heartbeats or RESUMEs the socket. A node whose wall clock is behind the
    stamp left by another must not rewrite it with its own ``now + TTL`` --
    that shortens the window and lets siblings prune a live socket as a ghost.
    """
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)

    ttl = session_module.CONNECTION_LEASE_TTL_S * 1000
    key = session_module.connection_info_key("conn-hw")
    t0 = 40_000

    # node-A (ahead) registered this socket; the stamp is one TTL ahead of
    # our wall clock. That is inside the bounded lease horizon, so it is a
    # plausible peer stamp we must preserve.
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    sm._valkey_register_connection(5, "conn-hw")
    high_water = int(fake.hashes[key]["expires_at"])
    assert high_water == t0 + ttl

    # node-B's clock lags the high-water stamp by 10s. A heartbeat refresh
    # at that lagging `now` must leave the shared deadline untouched.
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0 - 10_000)
    sm._valkey_refresh_connection_lease(5, "conn-hw")
    assert int(fake.hashes[key]["expires_at"]) == high_water

    # A RESUME-style re-registration on the lagging node must not shorten it
    # either.
    sm._valkey_register_connection(5, "conn-hw")
    assert int(fake.hashes[key]["expires_at"]) == high_water


def test_out_of_range_peer_lease_cannot_pin_ghost_member(monkeypatch):
    """A corrupt far-future lease must not keep a dead member counted.

    ``expires_at`` is peer-written. Trusting a value beyond any plausible
    deadline as proof of life pins the ghost in ``gateway:connections:<uid>``
    forever: it consumes the per-user connection quota and suppresses the
    offline transition on every sibling.
    """
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)
    t0 = 50_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    sm._valkey_register_connection(42, "conn-poisoned")
    key = session_module.connection_info_key("conn-poisoned")
    fake.hashes[key]["expires_at"] = str(t0 + 10**15)

    later = t0 + session_module.CONNECTION_LEASE_MAX_AHEAD_MS + 1
    monkeypatch.setattr(session_module, "_now_ms", lambda: later)
    assert sm.get_user_connection_count(42) == 0
    assert fake.sets.get(session_module.connection_registry_key(42), set()) == set()


def test_registration_replaces_out_of_range_peer_lease(monkeypatch):
    """Registering a connection heals a corrupt high-water stamp."""
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)
    t0 = 60_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    key = session_module.connection_info_key("conn-heal")
    fake.hashes[key] = {"expires_at": str(t0 + 10**15)}

    sm._valkey_register_connection(7, "conn-heal")

    assert int(fake.hashes[key]["expires_at"]) == (
        t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    )


def test_heartbeat_replaces_out_of_range_peer_lease(monkeypatch):
    """A heartbeat must not skip the rewrite (and TTL re-arm) forever."""
    fake = FakeValkey(worker_id="node-B")
    sm = _manager(monkeypatch, fake)
    t0 = 70_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    key = session_module.connection_info_key("conn-heal-hb")
    fake.hashes[key] = {"worker": "node-B", "expires_at": str(t0 + 10**15)}

    sm._valkey_refresh_connection_lease(5, "conn-heal-hb")

    assert int(fake.hashes[key]["expires_at"]) == (
        t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    )
