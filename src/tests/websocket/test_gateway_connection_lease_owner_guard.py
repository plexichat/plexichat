"""Renewing a cross-worker connection lease must re-check the owner token.

Regression for the multi-node gap where the gateway HEARTBEAT path extended
``conn:<id>:info.expires_at`` without checking that this worker still owned the
connection. A worker that lost it to a peer (the ``worker`` field now names
that peer) could keep renewing the peer's lease and stop siblings from pruning
it. Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.api.websocket.session as session_module

pytestmark = pytest.mark.unit


class OwnerStubValkey:
    """In-process Valkey double exposing only the lease-refresh fields."""

    def __init__(self):
        self.worker_id = "node-B"
        self.hashes = {}
        self.expire_calls = []
        self.hset_calls = []

    def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    def hset(self, key, field, value):
        self.hset_calls.append((key, field, str(value)))
        self.hashes.setdefault(key, {})[field] = str(value)
        return 1

    def expire(self, key, ttl):
        self.expire_calls.append((key, ttl))
        return 1


def _manager(monkeypatch, fake):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    sm = session_module.SessionManager()
    assert sm.worker_id == "node-B"
    return sm


KEY = session_module.connection_info_key("conn-x")


def test_owner_renewal_extends_own_lease(monkeypatch):
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 10_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0 + 1000)}

    sm._valkey_refresh_connection_lease(5, "conn-x")

    assert int(fake.hashes[KEY]["expires_at"]) == (
        t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    )
    assert fake.expire_calls == [(KEY, 3600)]


def test_stale_worker_cannot_extend_reclaimed_lease(monkeypatch):
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 20_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    # A peer re-claimed the connection: the owner token now names node-C.
    fake.hashes[KEY] = {"worker": "node-C", "expires_at": str(t0 + 1000)}

    sm._valkey_refresh_connection_lease(5, "conn-x")

    assert int(fake.hashes[KEY]["expires_at"]) == t0 + 1000
    assert fake.expire_calls == []


def test_missing_owner_fails_closed(monkeypatch):
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 30_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"expires_at": str(t0 + 1000)}

    sm._valkey_refresh_connection_lease(5, "conn-x")

    assert int(fake.hashes[KEY]["expires_at"]) == t0 + 1000
    assert fake.expire_calls == []


def test_bytes_owner_token_is_honoured(monkeypatch):
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    t0 = 40_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": b"node-B", "expires_at": str(t0 + 1000)}

    sm._valkey_refresh_connection_lease(5, "conn-x")
    fresh = t0 + session_module.CONNECTION_LEASE_TTL_S * 1000
    assert int(fake.hashes[KEY]["expires_at"]) == fresh

    fake.hashes[KEY]["worker"] = b"node-C"
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0 + 500)
    sm._valkey_refresh_connection_lease(5, "conn-x")
    assert int(fake.hashes[KEY]["expires_at"]) == fresh


def test_heartbeat_skips_lease_write_when_not_due(monkeypatch):
    """A heartbeat far ahead of the lease deadline writes nothing.

    The lease TTL is 120s and heartbeats arrive every ~45s, so refreshing
    (HSET + EXPIRE) on every frame rewrites a deadline that siblings cannot
    act on for another minute. Only a lease at/past its half-life is due.
    """
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    ttl_ms = session_module.CONNECTION_LEASE_TTL_S * 1000
    t0 = 50_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0 + ttl_ms - 1000)}

    sm._valkey_refresh_connection_lease(5, "conn-x")

    assert int(fake.hashes[KEY]["expires_at"]) == t0 + ttl_ms - 1000
    assert fake.hset_calls == []
    assert fake.expire_calls == []


def test_heartbeat_refreshes_lease_at_half_life(monkeypatch):
    """Exactly at the half-life boundary the lease is due and is extended."""
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    ttl_ms = session_module.CONNECTION_LEASE_TTL_S * 1000
    t0 = 60_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B", "expires_at": str(t0 + ttl_ms // 2)}

    sm._valkey_refresh_connection_lease(5, "conn-x")

    assert int(fake.hashes[KEY]["expires_at"]) == t0 + ttl_ms
    assert len(fake.hset_calls) == 1
    assert fake.expire_calls == [(KEY, 3600)]


def test_missing_lease_deadline_is_treated_as_due(monkeypatch):
    """No stored deadline cannot prove freshness, so the owner refreshes."""
    fake = OwnerStubValkey()
    sm = _manager(monkeypatch, fake)
    ttl_ms = session_module.CONNECTION_LEASE_TTL_S * 1000
    t0 = 70_000
    monkeypatch.setattr(session_module, "_now_ms", lambda: t0)
    fake.hashes[KEY] = {"worker": "node-B"}

    sm._valkey_refresh_connection_lease(5, "conn-x")

    assert int(fake.hashes[KEY]["expires_at"]) == t0 + ttl_ms
    assert fake.expire_calls == [(KEY, 3600)]
