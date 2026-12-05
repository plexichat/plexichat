"""Regression: a broker connection error must not leave the process-wide
Valkey singleton handing every worker a dead handle.

``get_client()`` used to return the cached ``_default_client`` forever; only
a fork (``_ensure_worker_local_client``) or an explicit ``setup()`` replaced
it. A connection failure on a live handle left ``_connected`` True and the
dead GLIDE handle cached, so every worker kept using it (and ``is_available``
kept reporting True) until the process restarted -- even though the dedicated
cross-worker pub/sub listener recreates its own client on the same failure.

The client now marks itself broken on a broker/connection error and drops the
dead handle; the next singleton access fails closed into a freshly built
client (left disconnected if the broker is still down). All doubles are
in-process; no real Valkey and no sleeps are used.
"""

import os
import threading
from types import SimpleNamespace

import pytest

import src.core.database.valkey_client as vc
from src.core.database.valkey_client import (
    ValkeyClient,
    ValkeyConnectionError,
    ValkeyOperationError,
)
from src.core.database.valkey_client import base as base_module

pytestmark = pytest.mark.unit


class _StubClient:
    """Minimal stand-in for the cached shared-store client."""

    def __init__(self, enabled=True, connect_ok=True):
        self.enabled = enabled
        self._owner_pid = os.getpid()
        self._connected = False
        self._aconnected = False
        self._broken = False
        self.connect_ok = connect_ok
        self.connect_calls = 0
        self.invalidate_calls = 0

    def connect(self):
        self.connect_calls += 1
        if not self.connect_ok:
            raise ValkeyConnectionError("broker unavailable")
        self._connected = True
        return True

    def invalidate_handles(self):
        self.invalidate_calls += 1
        self._connected = False
        self._aconnected = False


def _wire(monkeypatch, stale, fresh):
    monkeypatch.setattr(vc, "_default_client", stale)
    monkeypatch.setattr(vc, "ValkeyClient", lambda: fresh)
    return fresh


def test_broken_client_is_replaced_on_next_access(monkeypatch):
    stale = _StubClient()
    stale._connected = True
    stale._broken = True
    fresh = _StubClient()
    _wire(monkeypatch, stale, fresh)

    assert vc.get_client() is fresh
    assert stale.invalidate_calls == 1
    assert fresh.connect_calls == 1
    assert fresh._connected is True
    assert vc.is_available() is True


def test_failed_reconnect_is_disconnected_and_unavailable(monkeypatch):
    stale = _StubClient()
    stale._broken = True
    fresh = _StubClient(connect_ok=False)
    _wire(monkeypatch, stale, fresh)

    assert vc.get_client() is fresh
    assert fresh.connect_calls == 1
    assert fresh._connected is False
    assert vc.is_available() is False


def test_healthy_client_is_reused_without_reset(monkeypatch):
    current = _StubClient()
    current._connected = True
    monkeypatch.setattr(vc, "_default_client", current)

    def _no_build():
        raise AssertionError("a healthy client must not be recreated")

    monkeypatch.setattr(vc, "ValkeyClient", _no_build)
    assert vc.get_client() is current
    assert current.invalidate_calls == 0
    assert current.connect_calls == 0


def test_concurrent_access_resets_broken_client_once(monkeypatch):
    stale = _StubClient()
    stale._broken = True
    fresh = _StubClient()
    built = []

    def _build():
        built.append(fresh)
        return fresh

    monkeypatch.setattr(vc, "_default_client", stale)
    monkeypatch.setattr(vc, "ValkeyClient", _build)

    seen = []
    errors = []

    def _worker():
        try:
            seen.append(vc.get_client())
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert seen and all(client is fresh for client in seen)
    assert len(built) == 1
    assert stale.invalidate_calls == 1


def test_note_broker_error_drops_handle_and_marks_broken():
    client = ValkeyClient()
    client.enabled = True
    handle = object()
    client._client = handle
    client._aclient = handle
    client._pubsub_handle = handle
    client._connected = True
    client._aconnected = True

    client.note_broker_error(ConnectionError("broker disconnected"))

    assert client._broken is True
    assert client._client is None
    assert client._aclient is None
    assert client._pubsub_handle is None
    assert client._connected is False
    assert client._aconnected is False
    with pytest.raises(ValkeyConnectionError):
        client._ensure_connected()


def test_eval_lua_connection_error_marks_client_broken(monkeypatch):
    client = ValkeyClient()
    client.enabled = True
    client._connected = True

    class _DeadHandle:
        def invoke_script(self, *args, **kwargs):
            raise ConnectionError("broker disconnected")

    client._client = _DeadHandle()
    fake_module = SimpleNamespace(Script=lambda script: object())
    monkeypatch.setattr(
        base_module.importlib, "import_module", lambda name: fake_module
    )

    with pytest.raises(ValkeyOperationError):
        client.eval_lua("return 1")

    assert client._broken is True
    assert client._client is None
    assert client._connected is False
