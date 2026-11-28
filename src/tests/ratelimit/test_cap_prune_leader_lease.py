"""REGRESSION: the shared key-cap prune must run under a single leader lease.

Every worker throttles its cap prune on the same 60s interval and SCANs the
same ``ratelimit:*`` keyspace. Without leadership N workers duplicate the scan
and race to DELETE the same excess keys. The prune now runs under a bounded
owner-token lease (TTL + owner-validated renew + token-guarded release);
non-leaders skip the sweep and a lost lease fails closed before any shared
mutation.

Pure in-process stub: no real Valkey, no sleeps, no timing.
"""

from __future__ import annotations

import asyncio

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = pytest.mark.unit

CAP = 4


class _LeaseValkey:
    """In-process stub with a lock surface and a bounded SCAN page."""

    def __init__(self, *, leader=True, renew_ok=True):
        self.leader = leader
        self.renew_ok = renew_ok
        self.acquire_calls = 0
        self.renew_calls = 0
        self.release_calls = 0
        self.scan_calls = 0
        self.deleted = []
        self.keys = [f"ratelimit:principal:{i}" for i in range(CAP + 20)]

    # -- leader lease -----------------------------------------------------
    def acquire_lock(self, key, timeout=10.0, lock_timeout=30000):
        self.acquire_calls += 1
        assert key == valkey_module._CAP_PRUNE_LEASE_KEY
        assert 0 < timeout < 1.0
        assert 0 < lock_timeout <= 300_000
        return "tok-1" if self.leader else None

    def renew_lock(self, key, token, ttl):
        self.renew_calls += 1
        assert key == valkey_module._CAP_PRUNE_LEASE_KEY
        assert token == "tok-1"
        assert 0 < ttl <= 300_000
        return self.renew_ok

    def release_lock(self, key, token):
        self.release_calls += 1
        assert key == valkey_module._CAP_PRUNE_LEASE_KEY
        assert token == "tok-1"
        return True

    # -- shared keyspace --------------------------------------------------
    def keys_page(self, cursor, pattern, count):
        self.scan_calls += 1
        start = int(cursor)
        batch = self.keys[start : start + count]
        nxt = start + count if start + count < len(self.keys) else 0
        return nxt, list(batch)

    def ttl(self, key):
        return 86400

    def delete(self, *keys):
        self.deleted.extend(keys)
        return len(keys)


class _AsyncLeaseValkey(_LeaseValkey):
    async def aacquire_lock(self, key, timeout=10.0, lock_timeout=30000):
        return self.acquire_lock(key, timeout, lock_timeout)

    async def arenew_lock(self, key, token, ttl):
        return self.renew_lock(key, token, ttl)

    async def arelease_lock(self, key, token):
        return self.release_lock(key, token)

    async def akeys_page(self, cursor, pattern, count):
        return self.keys_page(cursor, pattern, count)

    async def attl(self, key):
        return self.ttl(key)

    async def adelete(self, *keys):
        return self.delete(*keys)


def _wire(monkeypatch, client):
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)
    monkeypatch.setattr(ValkeyStorage, "_CAP_CHECK_INTERVAL", 0)
    monkeypatch.setattr(ValkeyStorage, "MAX_BUCKET_KEYS", CAP)


def test_leader_prunes_shared_keyspace_and_releases_lease(monkeypatch):
    client = _LeaseValkey(leader=True)
    _wire(monkeypatch, client)
    ValkeyStorage()._maybe_enforce_key_cap(client)

    assert client.acquire_calls == 1
    assert client.scan_calls > 0
    assert client.renew_calls == 1
    assert client.deleted
    assert client.release_calls == 1


def test_non_leader_skips_the_shared_sweep(monkeypatch):
    client = _LeaseValkey(leader=False)
    _wire(monkeypatch, client)
    ValkeyStorage()._maybe_enforce_key_cap(client)

    assert client.acquire_calls == 1
    assert client.scan_calls == 0
    assert client.deleted == []
    assert client.release_calls == 0


def test_lost_lease_fails_closed_before_shared_delete(monkeypatch):
    client = _LeaseValkey(leader=True, renew_ok=False)
    _wire(monkeypatch, client)
    ValkeyStorage()._maybe_enforce_key_cap(client)

    assert client.acquire_calls == 1
    assert client.scan_calls > 0
    assert client.renew_calls == 1
    assert client.deleted == []
    assert client.release_calls == 1


def test_async_non_leader_skips_and_leader_prunes(monkeypatch):
    follower = _AsyncLeaseValkey(leader=False)
    _wire(monkeypatch, follower)
    asyncio.run(ValkeyStorage()._amaybe_enforce_key_cap(follower))
    assert follower.scan_calls == 0
    assert follower.deleted == []
    assert follower.release_calls == 0

    leader = _AsyncLeaseValkey(leader=True)
    asyncio.run(ValkeyStorage()._amaybe_enforce_key_cap(leader))
    assert leader.acquire_calls == 1
    assert leader.scan_calls > 0
    assert leader.renew_calls == 1
    assert leader.deleted
    assert leader.release_calls == 1


def test_lease_renewals_are_bounded_and_fail_closed():
    lease = valkey_module._CapPruneLease(
        "tok", lambda tok, ttl: True, lambda tok: True
    )
    for _ in range(valkey_module._CAP_PRUNE_LEASE_MAX_RENEWALS):
        assert lease.renew() is True
    assert lease.renew() is False
    with pytest.raises(RuntimeError):
        lease.check()

    assert 0 < valkey_module._CAP_PRUNE_LEASE_TTL_MS <= 300_000
    assert 0 < valkey_module._CAP_PRUNE_LEASE_ACQUIRE_TIMEOUT < 1.0
