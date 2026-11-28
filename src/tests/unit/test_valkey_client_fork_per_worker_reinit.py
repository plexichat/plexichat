"""Regression guard: the Valkey singleton must never cross a fork boundary.

A GLIDE sync handle owns a connection pool created in the process that built
it. When an app is imported/initialised before a pre-fork worker model forks
(gunicorn ``--preload``, uvicorn with a preloaded app), the module-level
``_default_client`` is inherited byte-for-byte by every child; two PIDs then
drive the same socket. The client records its owner PID and swaps in a fresh
client before any accessor can use an inherited handle. A failed re-connection
leaves the fresh client disconnected so guarded operations fail closed.
"""

import os

import src.core.database.valkey_client as vc
from src.core.database.valkey_client import ValkeyClient, ValkeyConnectionError


class _FakeValkeyClient:
    """Minimal stand-in with the attributes the singleton accessor touches."""

    def __init__(self, owner_pid, enabled=False):
        self._owner_pid = owner_pid
        self.enabled = enabled
        self._connected = False
        self._aconnected = False
        self.detach_calls = 0
        self.close_calls = 0
        self.connect_calls = 0

    def detach_after_fork(self):
        self.detach_calls += 1

    def close(self):
        self.close_calls += 1

    def connect(self):
        self.connect_calls += 1
        self._connected = True
        return True


def test_get_client_reinitializes_client_inherited_from_another_pid(monkeypatch):
    parent = _FakeValkeyClient(owner_pid=os.getpid() + 1000, enabled=False)
    fresh = _FakeValkeyClient(owner_pid=os.getpid(), enabled=False)
    monkeypatch.setattr(vc, "_default_client", parent)
    monkeypatch.setattr(vc, "ValkeyClient", lambda: fresh)

    first = vc.get_client()
    second = vc.get_client()

    assert first is fresh
    assert second is fresh
    assert parent.detach_calls == 1
    assert parent.close_calls == 0
    assert fresh._owner_pid == os.getpid()


def test_same_pid_client_is_reused_without_reinit(monkeypatch):
    current = _FakeValkeyClient(owner_pid=os.getpid(), enabled=False)
    monkeypatch.setattr(vc, "_default_client", current)

    assert vc.get_client() is current
    assert current.detach_calls == 0
    assert current.connect_calls == 0


def test_failed_worker_reconnect_leaves_client_disconnected(monkeypatch):
    class FailingClient(_FakeValkeyClient):
        def connect(self):
            self.connect_calls += 1
            raise ValkeyConnectionError("failover in progress")

    parent = _FakeValkeyClient(owner_pid=os.getpid() + 1000, enabled=False)
    fresh = FailingClient(owner_pid=os.getpid(), enabled=True)
    monkeypatch.setattr(vc, "_default_client", parent)
    monkeypatch.setattr(vc, "ValkeyClient", lambda: fresh)

    client = vc.get_client()

    assert client is fresh
    assert parent.detach_calls == 1
    assert parent.close_calls == 0
    assert fresh.connect_calls == 1
    assert fresh._connected is False
    assert vc.is_available() is False


def test_detach_after_fork_drops_handles_without_closing():
    class Handle:
        def __init__(self):
            self.closed = 0

        def close(self):
            self.closed += 1

    handle = Handle()
    client = object.__new__(ValkeyClient)
    client._client = handle
    client._aclient = handle
    client._pubsub_handle = handle
    client._connected = True
    client._aconnected = True
    client._owner_pid = os.getpid() + 1000

    client.detach_after_fork()

    assert client._client is None
    assert client._aclient is None
    assert client._pubsub_handle is None
    assert client._connected is False
    assert client._aconnected is False
    assert client._owner_pid == os.getpid()
    assert handle.closed == 0
