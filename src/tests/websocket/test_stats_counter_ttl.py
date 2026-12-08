"""The shared ``stats:total_connections`` gauge must carry a safety TTL.

Regression for a multi-worker hygiene gap in ``_valkey_register_connection``:
every sibling ephemeral key written there gets a bounded TTL -- the per-user
registry SET gets the 24h safety TTL and ``conn:<id>:info`` gets 1h -- but
the global connections counter was INCR'd with no EXPIRE at all. A worker
that crashed without unregistering (or whose registry member a sibling
pruned as a ghost) leaked its increment forever; the gauge could only drift
upward for the lifetime of the broker. Registration must refresh the same
24h safety TTL on the counter, exactly as it does for the registry SET.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.api.websocket.session as session_module

pytestmark = pytest.mark.unit


class FakeValkey:
    """Minimal in-process Valkey double recording counters and EXPIREs."""

    def __init__(self):
        self.worker_id = "node-B"
        self.sets = {}
        self.hashes = {}
        self.counters = {}
        self.expire_calls = []

    def incr(self, key):
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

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
        return dict(self.hashes.get(key, {}))

    def expire(self, key, ttl):
        self.expire_calls.append((key, ttl))
        return 1

    def delete(self, key):
        self.hashes.pop(key, None)
        self.sets.pop(key, None)
        return 1


def _manager(monkeypatch, fake):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(session_module, "_now_ms", lambda: 10_000)
    return session_module.SessionManager()


def test_registration_sets_safety_ttl_on_shared_connections_counter(monkeypatch):
    fake = FakeValkey()
    sm = _manager(monkeypatch, fake)

    sm._valkey_register_connection(42, "conn-1")

    key = session_module.TOTAL_CONNECTIONS_COUNTER_KEY
    assert key == "{conn}:stats:total_connections"
    assert fake.counters[key] == 1
    assert (key, session_module.TOTAL_CONNECTIONS_STATS_TTL_S) in fake.expire_calls
    # Same 24h safety window as the per-user registry SET.
    assert session_module.TOTAL_CONNECTIONS_STATS_TTL_S == 86400


def test_every_registration_refreshes_counter_ttl(monkeypatch):
    fake = FakeValkey()
    sm = _manager(monkeypatch, fake)

    sm._valkey_register_connection(42, "conn-1")
    sm._valkey_register_connection(7, "conn-2")

    key = session_module.TOTAL_CONNECTIONS_COUNTER_KEY
    ttl = session_module.TOTAL_CONNECTIONS_STATS_TTL_S
    assert fake.counters[key] == 2
    assert fake.expire_calls.count((key, ttl)) == 2
