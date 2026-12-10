"""A registry member must never be visible before its connection lease.

``gateway:connections:<uid>`` is a SET shared by every gateway worker, and a
sibling's count/prune path (``_valkey_prune_orphan_connections``) treats a
member whose ``conn:<id>:info`` lease is missing as a crashed worker's ghost
and SREMs it. Registration used to SADD the member first and write the lease
hash afterwards, so a concurrent sibling count landing in that window
permanently deleted a live connection's member -- only registration ever adds
it back, heartbeats do not. That undercounts the user (per-user cap bypass)
and lets disconnect-time offline detection fire while a socket is still open.

Assertions are scalar/attribute based; no real Valkey, threads or sleeps.
"""

from __future__ import annotations

import pytest

import src.api.websocket.session as session_module
from src.api.websocket.session import SessionManager, connection_registry_key

pytestmark = pytest.mark.unit

USER_ID = 11
CONN_ID = "conn-register-race"
WORKER = "node-B"


class _RegisterRaceValkey:
    """Valkey double whose ``sadd`` runs a sibling prune immediately.

    The re-entrant prune is the exact interleaving a concurrent
    ``get_user_connection_count`` reaches between another worker's SADD and its
    lease write, made deterministic without threads.
    """

    worker_id = WORKER

    def __init__(self):
        self.sets = {}
        self.hashes = {}
        self.manager = None
        self.prune_results = []

    def incr(self, key):
        return 1

    def expire(self, key, ttl):
        return 1

    def sadd(self, key, value):
        bucket = self.sets.setdefault(key, set())
        bucket.add(value)
        # A sibling worker's count/prune runs right here: the member is
        # visible but registration has not finished writing its lease yet.
        if self.manager is not None:
            self.prune_results.append(
                list(self.manager._valkey_prune_orphan_connections(USER_ID, {value}))
            )
        return 1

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

    def delete(self, key):
        self.hashes.pop(key, None)
        self.sets.pop(key, None)
        return 1


def test_registration_publishes_lease_before_registry_member(monkeypatch):
    fake = _RegisterRaceValkey()
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(session_module, "_now_ms", lambda: 10_000)
    sm = SessionManager()
    fake.manager = sm

    sm._valkey_register_connection(USER_ID, CONN_ID)

    member = f"{WORKER}:{CONN_ID}"
    assert fake.prune_results == [[member]]
    assert member in fake.sets[connection_registry_key(USER_ID)]
