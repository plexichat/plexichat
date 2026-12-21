"""Cross-worker RESUME must move the old socket's connection slot.

A resumable gateway session records the socket that currently owns it, but
``gateway:session:<id>`` never persisted that ``connection_id``.  A RESUME
landing on a *sibling* worker therefore hydrated a session with
``connection_id=None``: it could not tell that the resume was MOVING an
already-counted socket, so

* at the per-user connection cap the resume was rejected as if it allocated a
  brand-new connection (``can_user_connect`` counts the old socket), and
* the old ``<worker>:<conn>`` registry member was never dropped, so the user's
  global connection count stayed inflated until the old socket happened to
  time out.

The snapshot now carries the owning connection id, and a resume treats the
previous socket as live when its bounded lease and registry member still exist.

Entirely in-process: a stub Valkey store shared by two SessionManagers models
the CAS scripts and the owner-guarded teardown atomically.  No real Valkey,
threads or sleeps.
"""

from __future__ import annotations

import json

import pytest

import src.api.websocket.session as session_mod
from src.api.websocket.connection import Connection
from src.api.websocket.session import (
    Session,
    SessionManager,
    connection_registry_key,
)

pytestmark = pytest.mark.unit

USER_ID = 4242
COUNTER_KEY = session_mod.TOTAL_CONNECTIONS_COUNTER_KEY


class _Store:
    """Shared in-process Valkey state for both worker views."""

    def __init__(self) -> None:
        self.hashes: dict = {}
        self.sets: dict = {}
        self.strings: dict = {}


class _WorkerValkey:
    """Per-worker view over one shared store, modelling the Lua scripts."""

    def __init__(self, store: _Store, worker_id: str) -> None:
        self._store = store
        self.worker_id = worker_id

    # -- plain commands ---------------------------------------------------
    def get(self, key):
        return self._store.strings.get(key)

    def get_json(self, key):
        raw = self._store.strings.get(key)
        return json.loads(raw) if raw is not None else None

    def set_json(self, key, value, ttl=None):
        self._store.strings[key] = json.dumps(value, separators=(",", ":"))
        return True

    def delete(self, key):
        self._store.strings.pop(key, None)
        self._store.hashes.pop(key, None)
        self._store.sets.pop(key, None)
        return 1

    def incr(self, key):
        value = int(self._store.strings.get(key, 0)) + 1
        self._store.strings[key] = str(value)
        return value

    def decr(self, key):
        value = int(self._store.strings.get(key, 0)) - 1
        self._store.strings[key] = str(value)
        return value

    def expire(self, key, ttl):
        return 1

    def hset(self, key, field, value):
        self._store.hashes.setdefault(key, {})[field] = str(value)
        return 1

    def hget(self, key, field):
        return self._store.hashes.get(key, {}).get(field)

    def hgetall(self, key):
        return dict(self._store.hashes.get(key, {}))

    def sadd(self, key, value):
        bucket = self._store.sets.setdefault(key, set())
        before = len(bucket)
        bucket.add(value)
        return len(bucket) - before

    def srem(self, key, *values):
        bucket = self._store.sets.get(key, set())
        removed = 0
        for value in values:
            if value in bucket:
                bucket.remove(value)
                removed += 1
        return removed

    def smembers(self, key):
        return set(self._store.sets.get(key, set()))

    def sismember(self, key, value):
        return value in self._store.sets.get(key, set())

    # -- the three production Lua scripts, modelled atomically ------------
    def eval_lua(self, script, keys=None, args=None):
        keys = keys or []
        args = args or []
        if "HGET" in script and "DECR" in script:
            return self._unregister(keys, args)
        if "redis.call('SET'" in script:
            return self._cas_set(keys, args)
        if "redis.call('DEL'" in script:
            return self._cas_delete(keys, args)
        raise AssertionError("unmodelled script")

    def _unregister(self, keys, args):
        info_key, counter_key, registry_key = keys
        member, expected_owner = args
        owner = self._store.hashes.get(info_key, {}).get("worker")
        if not owner or owner != expected_owner:
            return 0
        self._store.hashes.pop(info_key, None)
        remaining = int(self._store.strings.get(counter_key, 0)) - 1
        self._store.strings[counter_key] = str(max(0, remaining))
        self._store.sets.get(registry_key, set()).discard(member)
        return 1

    def _cas_set(self, keys, args):
        key = keys[0]
        expected, payload = int(args[0]), args[2]
        current = self._store.strings.get(key)
        if current is None:
            current_version = -1
        else:
            doc = json.loads(current)
            if not isinstance(doc, dict) or not isinstance(doc.get("v"), int):
                return 0
            current_version = doc["v"]
        if current_version != expected:
            return 0
        self._store.strings[key] = payload
        return 1

    def _cas_delete(self, keys, args):
        key = keys[0]
        expected = int(args[0])
        current = self._store.strings.get(key)
        if current is None:
            return 1
        doc = json.loads(current)
        if not isinstance(doc, dict) or doc.get("v") != expected:
            return 0
        del self._store.strings[key]
        return 1


def _workers(monkeypatch, *, max_connections_per_user=5):
    store = _Store()
    valkey_a = _WorkerValkey(store, "node-A")
    valkey_b = _WorkerValkey(store, "node-B")
    monkeypatch.setattr(session_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(session_mod, "get_valkey_client", lambda: valkey_a)
    manager_a = SessionManager(max_connections_per_user=max_connections_per_user)
    monkeypatch.setattr(session_mod, "get_valkey_client", lambda: valkey_b)
    manager_b = SessionManager(max_connections_per_user=max_connections_per_user)
    return store, manager_a, manager_b


def _connection(manager: SessionManager, conn_id: str) -> Connection:
    conn = Connection(
        websocket=None, connection_id=conn_id, heartbeat_interval_ms=45000
    )
    manager.add_connection(conn)
    return conn


def _create_session_on_a(manager_a, conn_a):
    return manager_a.create_session(conn_a, USER_ID, 513)


def test_resume_on_sibling_worker_moves_connection_slot(monkeypatch):
    """The old member is dropped and the count does not grow on RESUME."""
    store, manager_a, manager_b = _workers(monkeypatch)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)
    registry = connection_registry_key(USER_ID)
    assert store.sets[registry] == {"node-A:conn-a"}
    assert store.strings[COUNTER_KEY] == "1"

    conn_b = _connection(manager_b, "conn-b")
    resumed = manager_b.resume_session(conn_b, session.session_id, 0)

    assert resumed is not None
    # The resumed slot replaced the old member instead of adding a second one.
    assert store.sets[registry] == {"node-B:conn-b"}
    assert manager_b.get_user_connection_count(USER_ID) == 1

    # The superseded socket's own cleanup still releases its info/gauge entry.
    manager_a.remove_connection("conn-a")
    assert store.strings[COUNTER_KEY] == "1"
    assert session_mod.connection_info_key("conn-a") not in store.hashes

    manager_b.remove_connection("conn-b")
    assert store.strings[COUNTER_KEY] == "0"


def test_resume_on_sibling_worker_at_cap_is_not_rejected(monkeypatch):
    """A reconnect to another worker MOVES the only slot; it must not be denied.

    ``can_user_connect`` counts the old socket still registered on the sibling,
    so without knowing which connection the session owns the resume looked like
    a sixth connection and was rejected even though it replaces the first.
    """
    store, manager_a, manager_b = _workers(monkeypatch, max_connections_per_user=1)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)
    assert manager_b.can_user_connect(USER_ID) is False

    conn_b = _connection(manager_b, "conn-b")
    resumed = manager_b.resume_session(conn_b, session.session_id, 0)

    assert resumed is not None
    assert store.sets[connection_registry_key(USER_ID)] == {"node-B:conn-b"}


def test_resume_with_dead_old_connection_still_enforces_cap(monkeypatch):
    """A session whose old lease is gone must not bypass the per-user cap."""
    store, manager_a, manager_b = _workers(monkeypatch, max_connections_per_user=1)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)
    # The old socket's registry member/lease vanished (crashed worker pruned).
    store.sets[connection_registry_key(USER_ID)].clear()
    store.hashes.pop(session_mod.connection_info_key("conn-a"), None)

    # Fill the cap with a different live socket on the sibling.
    conn_other = _connection(manager_b, "conn-other")
    manager_b.create_session(conn_other, USER_ID, 513)
    assert manager_b.can_user_connect(USER_ID) is False

    conn_b = _connection(manager_b, "conn-b")
    assert manager_b.resume_session(conn_b, session.session_id, 0) is None


def test_resume_after_handoff_back_to_first_worker_moves_slot(monkeypatch):
    """A second handoff (B -> A) still moves the one counted slot.

    After the session was resumed on B, A's local copy still names its own
    (now closed) socket.  The next RESUME landing back on A must merge the
    fresher shared owner, treat B's member as the live slot being moved, and
    leave exactly one registry member -- never resurrect A's stale socket or
    duplicate the count.
    """
    store, manager_a, manager_b = _workers(monkeypatch)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)
    registry = connection_registry_key(USER_ID)

    conn_b = _connection(manager_b, "conn-b")
    assert manager_b.resume_session(conn_b, session.session_id, 0) is not None
    assert store.sets[registry] == {"node-B:conn-b"}

    # The original socket is gone by the time the client reconnects to A.
    manager_a.remove_connection("conn-a")
    conn_a2 = _connection(manager_a, "conn-a2")
    resumed = manager_a.resume_session(conn_a2, session.session_id, 0)

    assert resumed is not None
    assert resumed.connection_id == "conn-a2"
    assert store.sets[registry] == {"node-A:conn-a2"}
    assert manager_a.get_user_connection_count(USER_ID) == 1


def test_shared_snapshot_with_malformed_connection_id_is_rejected(monkeypatch):
    """The peer-writable snapshot's connection id is validated before use."""
    store, manager_a, _ = _workers(monkeypatch)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)
    raw = json.loads(store.strings[manager_a._session_key(session.session_id)])
    raw["connection_id"] = {"not": "a string"}
    store.strings[manager_a._session_key(session.session_id)] = json.dumps(raw)

    assert manager_a._load_shared_session(session.session_id) is None


def test_merge_keeps_fresher_shared_owner_over_stale_local_socket(monkeypatch):
    """A dead local connection id must not shadow the sibling's live owner."""
    _, manager_a, manager_b = _workers(monkeypatch)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)

    stale = Session(
        session_id=session.session_id,
        user_id=USER_ID,
        connection_id="conn-dead",
    )
    manager_b._sessions[stale.session_id] = stale

    refreshed = manager_b.get_session(stale.session_id, refresh=True)

    assert refreshed is not None
    assert refreshed.connection_id == "conn-a"


def test_merge_keeps_live_local_socket(monkeypatch):
    """A live local socket is still the one RESUME has to move/close."""
    _, manager_a, manager_b = _workers(monkeypatch)
    conn_a = _connection(manager_a, "conn-a")
    session = _create_session_on_a(manager_a, conn_a)

    conn_local = _connection(manager_b, "conn-local")
    local = Session(
        session_id=session.session_id,
        user_id=USER_ID,
        connection_id=conn_local.connection_id,
    )
    manager_b._sessions[local.session_id] = local

    refreshed = manager_b.get_session(local.session_id, refresh=True)

    assert refreshed is not None
    assert refreshed.connection_id == "conn-local"
