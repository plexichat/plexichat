"""A node-id lease must follow the process-wide client across a broker failover.

``ValkeyClient`` marks itself broken on a broker/connection error and drops its
dead handle; the next ``get_client()`` swaps in a fresh client. ``NodeIdLease``
captured the client at claim time, so after a failover every refresh kept
calling the retired object, which raises ``ValkeyConnectionError`` before it can
reach the broker: the lease was neither renewed nor ever observed as "lost"
once its key expired on the promoted primary. A sibling then claims the node id
while this worker keeps emitting Snowflakes under it -- a double-claim the
lease exists to prevent. Refresh must adopt the replacement client, and a
promoted primary that never received the claim must surface as "lost".
"""

from __future__ import annotations

import pytest

import src.core.database.valkey_node_id as vni

pytestmark = pytest.mark.unit


class _Broker:
    """In-memory stand-in for the lease subset of ``ValkeyClient``."""

    def __init__(self, *, broken: bool = False):
        self.store = {}
        self._broken = broken
        self.eval_calls = 0
        self.get_calls = 0

    def set_nx(self, key, value, ttl=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    def get(self, key):
        self.get_calls += 1
        return self.store.get(key)

    def expire(self, key, ttl):
        return key in self.store

    def delete(self, key):
        return self.store.pop(key, None) is not None

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls += 1
        if self._broken:
            raise ConnectionError("broker unavailable")
        key, token = keys[0], args[0]
        if self.store.get(key) != token:
            return 0
        if script == vni._RELEASE_LUA:
            self.store.pop(key, None)
        return 1


def _broken_lease() -> tuple:
    """A lease claimed while healthy, then stranded on a dead handle."""
    stale = _Broker()
    lease = vni.claim_node_id(stale, start_refresh=False)
    stale._broken = True
    return stale, lease


def test_refresh_rebinds_to_replacement_client_after_failover(monkeypatch):
    stale, lease = _broken_lease()
    fresh = _Broker()
    fresh.store[lease.key] = lease.token
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: fresh)

    assert vni.refresh_lease(lease) == "ok"
    assert lease.client is fresh
    assert fresh.eval_calls == 1
    # The retired handle is never retried once a usable replacement exists.
    assert stale.eval_calls == 0


def test_refresh_reports_lost_when_promoted_primary_lacks_lease(monkeypatch):
    """The replica's view can miss the claim: it must degrade to "lost".

    Staying on the dead handle returned "error" forever, so the worker never
    deactivated the lease and never logged the collision risk.
    """
    _, lease = _broken_lease()
    fresh = _Broker()  # promoted replica never received the SET NX
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: fresh)

    assert vni.refresh_lease(lease) == "lost"
    assert fresh.eval_calls == 1


def test_refresh_stays_retriable_while_broker_is_still_down(monkeypatch):
    stale, lease = _broken_lease()
    down = _Broker(broken=True)
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: down)

    assert vni.refresh_lease(lease) == "error"
    # No healthy replacement: keep the lease active and retry, never "lost".
    assert lease.client is stale
    assert lease._active is True


def test_refresh_never_swaps_a_healthy_lease_client(monkeypatch):
    healthy = _Broker()
    lease = vni.claim_node_id(healthy, start_refresh=False)
    healthy.store[lease.key] = lease.token
    unrelated = _Broker()
    monkeypatch.setattr("src.core.database.get_valkey_client", lambda: unrelated)

    assert vni.refresh_lease(lease) == "ok"
    assert lease.client is healthy
    assert unrelated.eval_calls == 0
