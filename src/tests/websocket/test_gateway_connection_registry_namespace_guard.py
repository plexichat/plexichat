"""Regression: cache-eviction globs must not wipe the gateway registry.

``invalidate_pattern`` SCANs and bulk-DELETEs every key matching the caller's
glob, and avatar/profile routes invalidate ``user:*<uid>*`` / ``user:<uid>*``.
The cross-worker connection registry used to be stored at
``user:<uid>:connections``, so an ordinary profile update on any node silently
deleted the whole global set: the per-user concurrent-connection cap fell back
to node-local counts and the bounded ghost-lease bookkeeping lost its members.
The registry now lives in a dedicated ``gateway:connections:`` namespace that
cannot match those globs.

All assertions are scalar/attribute based and use an in-memory fake client:
no real Valkey, no timing, no sleeps.
"""

from __future__ import annotations

import fnmatch

import pytest

import src.api.websocket.session as session_module
from src.core.database.cache import operations as cache_ops

pytestmark = pytest.mark.unit

OLD_KEY = "user:42:connections"


class FakeValkey:
    """Minimal in-process Valkey double with globbable key deletion."""

    def __init__(self, worker_id="node-B"):
        self.worker_id = worker_id
        self.data = {}
        self.keys_patterns = []

    def incr(self, key):
        return 1

    def decr(self, key):
        return 1

    def sadd(self, key, value):
        bucket = self.data.setdefault(key, set())
        bucket.add(value)
        return 1

    def srem(self, key, *values):
        bucket = self.data.get(key, set())
        removed = 0
        for value in values:
            if value in bucket:
                bucket.remove(value)
                removed += 1
        return removed

    def smembers(self, key):
        return set(self.data.get(key, set()))

    def hset(self, key, field, value):
        self.data.setdefault(key, {})[field] = str(value)
        return 1

    def hgetall(self, key):
        return dict(self.data.get(key, {}))

    def expire(self, key, ttl):
        return 1

    def keys(self, pattern):
        self.keys_patterns.append(pattern)
        return [k for k in list(self.data) if fnmatch.fnmatch(k, pattern)]

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.data:
                self.data.pop(key)
                removed += 1
        return removed


@pytest.fixture
def fake(monkeypatch):
    client = FakeValkey()
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: client)
    monkeypatch.setattr(session_module, "_now_ms", lambda: 10_000)
    monkeypatch.setattr(cache_ops, "is_available", lambda: True)
    monkeypatch.setattr(cache_ops, "get_client", lambda: client)
    return client


def test_registry_key_outside_user_cache_globs(fake):
    key = session_module.connection_registry_key(42)

    assert key == "{conn}:gateway:connections:42"
    assert fnmatch.fnmatch(key, "user:*42*") is False
    assert fnmatch.fnmatch(key, "user:42*") is False
    # Documents the collision that motivated the namespace move.
    assert fnmatch.fnmatch(OLD_KEY, "user:*42*") is True
    assert fnmatch.fnmatch(OLD_KEY, "user:42*") is True


def test_avatar_style_invalidation_keeps_global_connection_registry(fake):
    sm = session_module.SessionManager()
    sm._valkey_register_connection(42, "conn-live")
    key = session_module.connection_registry_key(42)
    fake.data["user:42:profile"] = {"avatar": "x"}

    assert fake.data[key] == {"node-B:conn-live"}

    cache_ops.invalidate_pattern("user:*42*")

    assert fake.keys_patterns[-1] == "user:*42*"
    assert "user:42:profile" not in fake.data
    assert fake.data[key] == {"node-B:conn-live"}
    assert sm.get_user_connection_count(42) == 1
