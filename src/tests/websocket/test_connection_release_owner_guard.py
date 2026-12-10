"""Regression: a reclaimed connection lease must not be released by its old owner.

The shared teardown script compares the info hash's ``worker`` field (the
lease token) with the caller's token before deleting anything. A worker that
lost the lease to a peer on another node therefore cannot drop the peer's info
hash, counter or registry member. All stubs are in-process; no real Valkey,
threads or sleeps are used.
"""

from types import SimpleNamespace

from src.api.websocket import session as session_module
from src.api.websocket.session import (
    SessionManager,
    connection_info_key,
    connection_registry_key,
)

USER_ID = 7
CONN_ID = "conn-owner-guard"
WORKER = "worker-a"
PEER = "worker-b"
INFO_KEY = connection_info_key(CONN_ID)
COUNTER_KEY = session_module.TOTAL_CONNECTIONS_COUNTER_KEY
REGISTRY_KEY = connection_registry_key(USER_ID)
MEMBER = f"{WORKER}:{CONN_ID}"
PEER_MEMBER = f"{PEER}:{CONN_ID}"


class _OwnerGuardedValkey:
    """In-process model of the Lua script's owner-token guard."""

    worker_id = WORKER

    def __init__(self, owner=PEER):
        self.info = {INFO_KEY: {"worker": owner, "expires_at": "9999999999999"}}
        self.counters = {COUNTER_KEY: 1}
        self.members = {MEMBER, PEER_MEMBER}
        self.eval_calls = 0

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls += 1
        # The guard lives inside the one atomic script, not in a separate
        # round trip that a racing worker could slip between.
        assert "HGET" in script and "'worker'" in script
        assert args is not None and len(args) == 2
        info_key, counter_key, registry_key = keys
        member, expected_owner = args
        owner = self.info.get(info_key, {}).get("worker")
        if not owner or str(owner) != str(expected_owner):
            return 0
        self.info.pop(info_key, None)
        self.counters[counter_key] -= 1
        self.members.discard(member)
        return 1

    def smembers(self, key):
        return set(self.members)


def _manager(monkeypatch, stub):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: stub)
    return SessionManager()


def _held(mgr):
    conn = SimpleNamespace(connection_id=CONN_ID, user_id=USER_ID)
    mgr._connections[CONN_ID] = conn
    mgr._user_connections[USER_ID] = {CONN_ID}
    return conn


def test_stale_owner_cannot_release_a_reclaimed_lease(monkeypatch):
    stub = _OwnerGuardedValkey(owner=PEER)
    mgr = _manager(monkeypatch, stub)
    conn = _held(mgr)

    assert mgr.remove_connection(CONN_ID) is None

    assert stub.eval_calls == 1
    # Fail closed: no shared state was touched, the new owner's lease survives.
    assert stub.info[INFO_KEY]["worker"] == PEER
    assert stub.counters[COUNTER_KEY] == 1
    assert PEER_MEMBER in stub.members
    # Local ownership is retained; the release was not performed.
    assert mgr._connections.get(CONN_ID) is conn
    assert mgr._user_connections.get(USER_ID) == {CONN_ID}


def test_current_owner_releases_in_one_guarded_script(monkeypatch):
    stub = _OwnerGuardedValkey(owner=WORKER)
    mgr = _manager(monkeypatch, stub)
    conn = _held(mgr)

    assert mgr.remove_connection(CONN_ID) is conn

    assert stub.eval_calls == 1
    assert INFO_KEY not in stub.info
    assert stub.counters[COUNTER_KEY] == 0
    assert MEMBER not in stub.members
    assert CONN_ID not in mgr._connections
