"""REGRESSION: user-session cache invalidation is fail-closed on broker delete.

``invalidate_user_sessions`` used to drop local L1 copies and report a
positive removal count even when Valkey refused every DELETE/SREM, leaving the
``session:<sid>`` payloads and ``user_sessions`` index live for sibling
workers. These tests drive it with an in-process stub client and assert the
broker teardown runs first and a broker failure yields ``0`` with local state
intact. No real Valkey server, sleeps or network are involved.
"""

from __future__ import annotations

import pytest

import src.core.database.cache.session as session_cache
from src.core.database.cache.base import mem_cache_get, mem_cache_set

pytestmark = pytest.mark.unit


class _StubClient:
    """Minimal in-process Valkey stand-in recording teardown traffic."""

    def __init__(self, data, fail_delete=False):
        self.data = {k: set(v) if isinstance(v, set) else v for k, v in data.items()}
        self.fail_delete = fail_delete
        self.delete_calls = []
        self.srem_calls = []

    def smembers(self, key):
        return set(self.data.get(key, set()))

    def exists(self, key):
        return int(key in self.data)

    def srem(self, key, *values):
        self.srem_calls.append((key, values))
        members = self.data.get(key, set())
        for value in values:
            members.discard(value)
        return len(values)

    def delete(self, *keys):
        if self.fail_delete:
            raise session_cache.ValkeyOperationError("broker unavailable")
        self.delete_calls.append(tuple(keys))
        removed = 0
        for key in keys:
            if key in self.data:
                del self.data[key]
                removed += 1
        return removed


def _wire(monkeypatch, client, available=True):
    monkeypatch.setattr(session_cache, "get_client", lambda: client)
    monkeypatch.setattr(session_cache, "is_available", lambda: available)


def test_broker_delete_failure_reports_zero_and_keeps_local(monkeypatch):
    client = _StubClient(
        {"user_sessions:9101": {"s-9101"}, "session:s-9101": {"user_id": 9101}},
        fail_delete=True,
    )
    _wire(monkeypatch, client)
    mem_cache_set("session:s-9101", {"user_id": 9101, "v": "live"}, 60)

    assert session_cache.invalidate_user_sessions(9101) == 0

    # Nothing was actually removed from either tier.
    assert "session:s-9101" in client.data
    assert "user_sessions:9101" in client.data
    assert mem_cache_get("session:s-9101") is not None
    # Shared teardown was attempted before any local eviction decision.
    assert client.delete_calls == []


def test_successful_broker_teardown_drops_local_and_reports_count(monkeypatch):
    client = _StubClient(
        {"user_sessions:9102": {"s-9102"}, "session:s-9102": {"user_id": 9102}},
    )
    _wire(monkeypatch, client)
    mem_cache_set("session:s-9102", {"user_id": 9102, "v": "live"}, 60)

    # One session, one count: the L1 entry is the mirror cache_set writes
    # behind the shared payload, so counting both tiers would report a single
    # logout as two invalidated sessions.
    assert session_cache.invalidate_user_sessions(9102) == 1
    assert ("session:s-9102", "user_sessions:9102") in client.delete_calls
    assert "session:s-9102" not in client.data
    assert "user_sessions:9102" not in client.data
    assert mem_cache_get("session:s-9102") is None
    # No post-local-drop SREM: the whole index was deleted authoritatively.
    assert client.srem_calls == []


def test_no_shared_tier_still_evicts_local(monkeypatch):
    client = _StubClient({})
    _wire(monkeypatch, client, available=False)
    mem_cache_set("session:s-9103", {"user_id": 9103, "v": "live"}, 60)

    assert session_cache.invalidate_user_sessions(9103) == 1
    assert mem_cache_get("session:s-9103") is None
    assert client.delete_calls == []
