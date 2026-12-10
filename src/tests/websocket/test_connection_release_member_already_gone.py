"""Regression: an already-pruned registry member must not fail the release.

The shared teardown script is owner-guarded and atomically deletes
``conn:<id>:info``, decrements ``stats:total_connections`` and SREMs the
``gateway:connections:<uid>`` member. The script used to return the SREM
count as its success signal. That member can already be gone when the
socket's cleanup finally runs -- a cross-worker RESUME drops the old
connection's member immediately, the registry write cap evicts surplus
members and the ghost-lease prune removes expired ones -- so SREM returned 0
after a fully successful teardown. ``remove_connection`` then treated the
release as failed and kept local ownership forever: the info hash was
already deleted, so every retry failed the owner guard and the worker's
``_connections`` registry grew until the total-connection ceiling refused
all new sockets.

All stubs are in-process; no real Valkey, threads or sleeps are used.
"""

from types import SimpleNamespace

from src.api.websocket import session as session_module
from src.api.websocket.session import (
    SessionManager,
    connection_info_key,
    connection_registry_key,
)

USER_ID = 7
CONN_ID = "conn-member-gone"
WORKER = "worker-a"
INFO_KEY = connection_info_key(CONN_ID)
COUNTER_KEY = session_module.TOTAL_CONNECTIONS_COUNTER_KEY
REGISTRY_KEY = connection_registry_key(USER_ID)
MEMBER = f"{WORKER}:{CONN_ID}"


class _MemberAlreadyGoneValkey:
    """In-process model of the teardown script's real return contract.

    The member was already dropped by a sibling (cross-worker resume) or a
    registry cap/prune, so SREM removes nothing. The guard still passes and
    the other two keys are still torn down.
    """

    worker_id = WORKER

    def __init__(self):
        self.info = {INFO_KEY: {"worker": WORKER, "expires_at": "9999999999999"}}
        self.counters = {COUNTER_KEY: 1}
        self.members = set()  # already dropped elsewhere

    def eval_lua(self, script, keys=None, args=None):
        info_key, counter_key, registry_key = keys
        owner = self.info.get(info_key, {}).get("worker")
        if not owner or str(owner) != str(args[1]):
            return 0
        self.info.pop(info_key, None)
        self.counters[counter_key] -= 1
        self.members.discard(args[0])
        # Mirror the production script's terminal expression: returning the
        # SREM count is exactly the bug (it is 0 here); a release that
        # reached this point reports success explicitly.
        if "return redis.call('SREM'" in script:
            return 0
        return 1


def _manager(monkeypatch, stub):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: stub)
    return SessionManager()


def test_release_completes_when_member_was_dropped_elsewhere(monkeypatch):
    stub = _MemberAlreadyGoneValkey()
    mgr = _manager(monkeypatch, stub)
    conn = SimpleNamespace(connection_id=CONN_ID, user_id=USER_ID)
    mgr._connections[CONN_ID] = conn
    mgr._user_connections[USER_ID] = {CONN_ID}

    assert mgr.remove_connection(CONN_ID) is conn

    # The owner-guarded teardown ran on the shared keys...
    assert stub.info == {}
    assert stub.counters[COUNTER_KEY] == 0
    # ...and local ownership was dropped, so the worker registry cannot leak.
    assert CONN_ID not in mgr._connections
    assert USER_ID not in mgr._user_connections
