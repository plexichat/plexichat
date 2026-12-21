"""A renewing lock lease must follow the process-wide client across a failover.

``ValkeyClient`` marks itself broken on a broker/connection error and drops its
dead handle; the next ``get_client()`` swaps in a fresh client. ``RenewingLease``
captured the client when the lock was acquired, so after a failover every
renewal kept calling the retired object, which raises before it can reach the
broker: the lease could never be extended even though a healthy replacement was
already installed, and a long critical section was aborted as "lost". The lease
must adopt the replacement, while a healthy client (or a lightweight test double
without the broker's marker) is never swapped for unrelated process state.
"""

from __future__ import annotations

import pytest

from src.core.database.valkey_client.lock import RenewingLease

pytestmark = pytest.mark.unit

KEY = "presence:startup_sweep"
TOKEN = "owner-token"


class _Store:
    """Ownership state shared by the retired and replacement handles."""

    def __init__(self, owner: str = TOKEN):
        self.owner = owner
        self.renewed = []
        self.released = []

    def renew(self, key, token):
        self.renewed.append((key, token))
        return self.owner == token

    def release(self, key, token):
        self.released.append((key, token))
        if self.owner != token:
            return False
        self.owner = None
        return True


class _Client:
    """In-memory stand-in for the lease subset of ``ValkeyClient``."""

    def __init__(self, store, *, broken: bool = False):
        self.store = store
        self._broken = broken
        self.renew_calls = []
        self.release_calls = []

    def renew_lock(self, key, token, lock_timeout):
        self.renew_calls.append((key, token, lock_timeout))
        if self._broken:
            raise ConnectionError("broker unavailable")
        return self.store.renew(key, token)

    def release_lock(self, key, token):
        self.release_calls.append((key, token))
        if self._broken:
            raise ConnectionError("broker unavailable")
        return self.store.release(key, token)


def _lease(client, **kwargs):
    return RenewingLease(client, KEY, TOKEN, 15_000, heartbeat=False, **kwargs)


def _stranded_lease(store) -> tuple:
    """A lease claimed while healthy, then stranded on a dead handle."""
    stale = _Client(store)
    lease = _lease(stale)
    stale._broken = True
    return stale, lease


def test_renew_rebinds_to_replacement_client_after_failover(monkeypatch):
    store = _Store()
    stale, lease = _stranded_lease(store)
    fresh = _Client(store)
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: fresh)

    assert lease.renew() is True
    assert lease.client is fresh
    # The retired handle is never retried once a usable replacement exists.
    assert stale.renew_calls == []
    assert fresh.renew_calls == [(KEY, TOKEN, 15_000)]
    assert lease.lost is False
    lease.check()


def test_renew_after_failover_reports_lost_when_claim_is_gone(monkeypatch):
    """The promoted broker may not have the claim: that must fail closed."""
    store = _Store(owner="sibling-token")
    _, lease = _stranded_lease(store)
    fresh = _Client(store)
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: fresh)

    assert lease.renew() is False
    assert lease.lost is True
    assert fresh.renew_calls == [(KEY, TOKEN, 15_000)]


def test_renew_stays_fail_closed_while_broker_is_still_down(monkeypatch):
    store = _Store()
    stale, lease = _stranded_lease(store)
    down = _Client(store, broken=True)
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: down)

    assert lease.renew() is False
    assert lease.lost is True
    # No healthy replacement: keep the old object rather than adopt a dead one.
    assert lease.client is stale
    assert down.renew_calls == []


def test_renew_never_swaps_a_healthy_lease_client(monkeypatch):
    store = _Store()
    healthy = _Client(store)
    lease = _lease(healthy)
    unrelated = _Client(store)
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: unrelated)

    assert lease.renew() is True
    assert lease.client is healthy
    assert unrelated.renew_calls == []


def test_renew_keeps_a_client_without_the_broker_marker(monkeypatch):
    class _Double:
        def renew_lock(self, key, token, lock_timeout):
            return True

    double = _Double()
    lease = _lease(double)
    unrelated = _Client(_Store())
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: unrelated)

    assert lease.renew() is True
    assert lease.client is double
