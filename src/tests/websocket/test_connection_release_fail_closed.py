"""Regression: a failed connection unregister must not drop local ownership.

``remove_connection`` used to pop local ``_connections`` / ``_user_connections``
ownership before deleting the shared ``conn:<id>:info`` record in Valkey. A
transient broker error left the shared record live while this worker reported
the socket gone, so a sibling could rehydrate/count an already released socket.
Local ownership is now conditional on broker success. All stubs are in-process;
no real Valkey and no sleeps are used.
"""

import time
from types import SimpleNamespace

from src.api.websocket import session as session_module
from src.api.websocket.session import SessionManager, connection_info_key

USER_ID = 7
CONN_ID = "conn-1"
MEMBER = "worker-a:conn-1"
INFO_KEY = connection_info_key(CONN_ID)


class _StubValkey:
    """In-process Valkey stand-in for the connection release path."""

    worker_id = "worker-a"

    def __init__(self):
        self.members = {MEMBER}
        self.info = {
            INFO_KEY: {
                "worker": "worker-a",
                "expires_at": str(int(time.time() * 1000) + 60_000),
            }
        }
        self.fail_delete = True
        self.delete_calls = 0
        self.local_at_delete = []
        self.manager = None
        self.counters = {session_module.TOTAL_CONNECTIONS_COUNTER_KEY: 1}

    def eval_lua(self, script, keys=None, args=None):
        """Model the one-script atomic teardown used by production.

        A failing script applies NOTHING (Lua errors roll back the whole
        script), which is exactly the guarantee the production path relies on.
        """
        self.delete_calls += 1
        if self.manager is not None:
            # Keep the historical assertion shape: first key + local ownership.
            self.local_at_delete.append((keys[0], CONN_ID in self.manager._connections))
        if self.fail_delete:
            raise OSError("broker unavailable")
        info_key, counter_key, registry_key = keys
        self.info.pop(info_key, None)
        self.counters[counter_key] -= 1
        self.members.discard(args[0])
        return 1

    def decr(self, key):
        return 0

    def srem(self, key, member):
        self.members.discard(str(member))

    def delete(self, key):
        self.delete_calls += 1
        if self.manager is not None:
            self.local_at_delete.append((key, CONN_ID in self.manager._connections))
        if self.fail_delete:
            raise OSError("broker unavailable")
        self.info.pop(key, None)
        return 1

    def smembers(self, key):
        return set(self.members)

    def hgetall(self, key):
        return dict(self.info.get(key, {}))


def _manager(monkeypatch, stub):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: stub)
    mgr = SessionManager()
    stub.manager = mgr
    return mgr


def test_connection_broker_error_keeps_local_ownership(monkeypatch):
    stub = _StubValkey()
    mgr = _manager(monkeypatch, stub)
    conn = SimpleNamespace(connection_id=CONN_ID, user_id=USER_ID)
    mgr._connections[CONN_ID] = conn
    mgr._user_connections[USER_ID] = {CONN_ID}

    assert mgr.remove_connection(CONN_ID) is None
    assert mgr._connections.get(CONN_ID) is conn
    assert mgr._user_connections.get(USER_ID) == {CONN_ID}
    assert stub.delete_calls == 1
    # Broker teardown ran while local ownership was still held.
    assert stub.local_at_delete == [(INFO_KEY, True)]

    stub.fail_delete = False
    assert mgr.remove_connection(CONN_ID) is conn
    assert CONN_ID not in mgr._connections
    assert USER_ID not in mgr._user_connections
    assert stub.delete_calls == 2
    assert stub.local_at_delete[-1] == (INFO_KEY, True)


def test_failed_release_does_not_rehydrate_ghost_connection(monkeypatch):
    stub = _StubValkey()
    mgr = _manager(monkeypatch, stub)
    conn = SimpleNamespace(connection_id=CONN_ID, user_id=USER_ID)
    mgr._connections[CONN_ID] = conn
    mgr._user_connections[USER_ID] = {CONN_ID}

    # Failed delete: shared registry entry stays live, so a sibling count still
    # sees the connection (fail closed: do not report it as released).
    assert mgr.remove_connection(CONN_ID) is None
    assert mgr.get_user_connection_count(USER_ID) == 1

    stub.fail_delete = False
    assert mgr.remove_connection(CONN_ID) is conn
    assert mgr.get_user_connection_count(USER_ID) == 0
