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

    def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    def hset(self, key, field, value):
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


KEY = "conn:conn-x:info"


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
