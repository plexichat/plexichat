"""Regression: cross-worker connection release must be ONE atomic Valkey script.

``_valkey_unregister_connection`` used to mutate three related shared keys in
separate round trips -- DEL ``conn:<id>:info``, DECR ``stats:total_connections``
and SREM ``gateway:connections:<uid>``. A broker failure after the first left a
partial teardown that sibling workers could observe and act on: the
authoritative info hash gone while the registry member and global counter still
advertised a live socket, or the counter decremented while the member survived.

The teardown is now a single Lua script (one round trip, all keys or none) with
the fail-closed ``False`` return preserved. These stubs model that all-or-nothing
contract in-process; no real Valkey and no sleeps are used.
"""

from types import SimpleNamespace

from src.api.websocket import session as session_module
from src.api.websocket.session import (
    SessionManager,
    connection_info_key,
    connection_registry_key,
)

USER_ID = 7
CONN_ID = "conn-atomic-1"
WORKER = "worker-a"
INFO_KEY = connection_info_key(CONN_ID)
COUNTER_KEY = session_module.TOTAL_CONNECTIONS_COUNTER_KEY
REGISTRY_KEY = connection_registry_key(USER_ID)
MEMBER = f"{WORKER}:{CONN_ID}"


class _AtomicValkey:
    """In-process stub of the single-script teardown contract.

    A Lua error rolls back every write in the script, so a failed script
    applies nothing -- exactly the guarantee the production path relies on.
    """

    worker_id = WORKER

    def __init__(self):
        self.members = {MEMBER}
        self.info = {INFO_KEY: {"worker": WORKER, "expires_at": "9999999999999"}}
        self.counters = {COUNTER_KEY: 1}
        self.fail_script = False
        self.eval_calls = 0

    def eval_lua(self, script, keys=None, args=None):
        self.eval_calls += 1
        if self.fail_script:
            raise OSError("broker unavailable")
        info_key, counter_key, registry_key = keys
        self.info.pop(info_key, None)
        self.counters[counter_key] -= 1
        self.members.discard(args[0])
        return 1


def _manager(monkeypatch, stub):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: stub)
    return SessionManager()


def _held_connection(mgr):
    conn = SimpleNamespace(connection_id=CONN_ID, user_id=USER_ID)
    mgr._connections[CONN_ID] = conn
    mgr._user_connections[USER_ID] = {CONN_ID}
    return conn


def test_script_failure_leaves_no_partial_shared_state(monkeypatch):
    stub = _AtomicValkey()
    stub.fail_script = True
    mgr = _manager(monkeypatch, stub)
    _held_connection(mgr)

    assert mgr.remove_connection(CONN_ID) is None

    # One script, not three sequential round trips, and it carries all three
    # mutations.
    assert stub.eval_calls == 1
    script = session_module._UNREGISTER_CONNECTION_LUA
    assert "DEL" in script
    assert "DECR" in script
    assert "SREM" in script

    # Fail closed: local ownership is retained so the release can be retried.
    assert CONN_ID in mgr._connections
    assert CONN_ID in mgr._user_connections[USER_ID]

    # No partial shared teardown: every related key is untouched.
    assert INFO_KEY in stub.info
    assert stub.counters[COUNTER_KEY] == 1
    assert MEMBER in stub.members


def test_successful_script_tears_down_every_key_in_one_call(monkeypatch):
    stub = _AtomicValkey()
    mgr = _manager(monkeypatch, stub)
    conn = _held_connection(mgr)

    assert mgr.remove_connection(CONN_ID) is conn
    assert stub.eval_calls == 1
    assert INFO_KEY not in stub.info
    assert stub.counters[COUNTER_KEY] == 0
    assert MEMBER not in stub.members
    assert CONN_ID not in mgr._connections


def test_retry_after_script_failure_applies_once(monkeypatch):
    stub = _AtomicValkey()
    stub.fail_script = True
    mgr = _manager(monkeypatch, stub)
    _held_connection(mgr)

    assert mgr.remove_connection(CONN_ID) is None
    assert stub.eval_calls == 1
    assert INFO_KEY in stub.info

    stub.fail_script = False
    conn = mgr._connections[CONN_ID]
    assert mgr.remove_connection(CONN_ID) is conn
    assert stub.eval_calls == 2
    assert INFO_KEY not in stub.info
    assert stub.counters[COUNTER_KEY] == 0
    assert MEMBER not in stub.members
