"""Regression: a TTL lock held across a long section must keep its lease.

In-process stubs only: a token store stands in for Valkey and a fake monotonic
clock drives the refresh schedule. No network, no threads, no sleeps.
"""

import pytest

from src.core.database.valkey_client.lock import (
    LeaseLostError,
    RenewingLease,
    _MAX_LOCK_TTL_MS,
)

KEY = "presence:startup_sweep"
OWNER = "owner-token"


class _LeaseStore:
    def __init__(self):
        self.owner = None
        self.ttl_ms = None
        self.renew_calls = []
        self.release_calls = []

    def acquire(self, token, ttl_ms):
        if self.owner is not None:
            return False
        self.owner, self.ttl_ms = token, ttl_ms
        return True

    def renew(self, key, token, ttl_ms):
        if self.owner != token:
            return False
        self.ttl_ms = min(int(ttl_ms), _MAX_LOCK_TTL_MS)
        self.renew_calls.append((key, token, self.ttl_ms))
        return True

    def release(self, key, token):
        self.release_calls.append((key, token))
        if self.owner != token:
            return False
        self.owner, self.ttl_ms = None, None
        return True

    def reclaim(self, token):
        # TTL elapsed and a second worker's SET NX replaced our claim.
        self.owner, self.ttl_ms = token, 15_000


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class _Client:
    def __init__(self, store):
        self.store = store

    def renew_lock(self, key, token, lock_timeout):
        return self.store.renew(key, token, lock_timeout)

    def release_lock(self, key, token):
        return self.store.release(key, token)


def _lease(store, clock, ttl=15_000, **kwargs):
    return RenewingLease(
        _Client(store), KEY, OWNER, ttl,
        clock=clock, heartbeat=False, **kwargs
    )


def test_refresh_while_held_is_owner_validated_and_bounded():
    store, clock = _LeaseStore(), _Clock()
    assert store.acquire(OWNER, 15_000)
    lease = _lease(store, clock, ttl=_MAX_LOCK_TTL_MS + 10_000)

    assert lease.ttl_ms == _MAX_LOCK_TTL_MS
    assert lease.renewals == 0
    assert lease.lost is False
    # Not yet due: no broker round trip while the lease is still fresh.
    assert lease.tick() is True
    assert store.renew_calls == []

    clock.advance(lease.interval_s + 0.001)
    assert lease.tick() is True
    assert lease.renewals == 1
    assert store.renew_calls == [(KEY, OWNER, _MAX_LOCK_TTL_MS)]
    lease.check()


def test_refresh_failure_fails_closed_and_release_is_owner_validated():
    store, clock = _LeaseStore(), _Clock()
    assert store.acquire(OWNER, 15_000)
    lease = _lease(store, clock)

    store.reclaim("second-worker-token")
    clock.advance(lease.interval_s + 0.001)
    assert lease.tick() is False
    assert lease.lost is True
    assert lease.renewals == 0
    assert store.renew_calls == []
    with pytest.raises(LeaseLostError):
        lease.check()
    # A lost holder must not free the successor's claim.
    assert lease.release() is False
    assert store.owner == "second-worker-token"
    assert store.ttl_ms == 15_000


def test_refresh_count_is_bounded():
    store, clock = _LeaseStore(), _Clock()
    assert store.acquire(OWNER, 15_000)
    lease = _lease(store, clock, max_renewals=2)

    for _ in range(2):
        clock.advance(lease.interval_s + 0.001)
        assert lease.tick() is True
    assert lease.renewals == 2

    clock.advance(lease.interval_s + 0.001)
    assert lease.tick() is False
    assert lease.lost is True
    assert len(store.renew_calls) == 2
    assert lease.release() is True
    assert store.owner is None
