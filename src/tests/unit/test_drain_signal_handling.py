"""Regression: SIGTERM drain logic must live on uvicorn's own handler.

uvicorn's ``capture_signals`` installs its own SIGINT/SIGTERM handlers for the
whole ``serve()`` window, replacing handlers registered around
``Server.run()``. A drain hook registered outside therefore only ran after
uvicorn re-raised the captured signal -- after the socket was closed and
clients disconnected -- so the readiness probe never flipped to 503 while the
load balancer could still route to the worker, and gateway sockets were torn
down with uvicorn's generic 1012 close instead of the documented
SERVER_STATUS + SERVER_SHUTDOWN (4017) handshake.

Assertions are scalar/attribute based.
"""

from __future__ import annotations

import asyncio
import signal
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api as api
from src.api.websocket import gateway as gateway_mod
from src.api.websocket import handshake as handshake_mod
from src.api.websocket.session import SessionManager
from src.server import drain
from src.server.lifecycle import (
    DRAIN_GRACE_SECONDS,
    PlexichatServer,
    _build_uvicorn_server,
)


@pytest.fixture(autouse=True)
def _reset_drain_flag():
    drain.reset()
    yield
    drain.reset()


def test_signal_without_running_loop_falls_back_to_uvicorn_shutdown():
    owner = PlexichatServer()
    server = _build_uvicorn_server(None, owner)
    owner.server = server

    server.handle_exit(signal.SIGTERM, None)

    assert drain.is_draining() is True
    assert server.should_exit is True


@pytest.mark.asyncio
async def test_first_signal_drains_before_letting_uvicorn_exit(monkeypatch):
    owner = PlexichatServer()
    server = _build_uvicorn_server(None, owner)
    owner.server = server
    started = asyncio.Event()

    async def _fake_drain(grace_seconds: float = DRAIN_GRACE_SECONDS) -> None:
        started.set()
        server.should_exit = True

    monkeypatch.setattr(owner, "_drain_and_stop", _fake_drain)

    server.handle_exit(signal.SIGTERM, None)

    assert drain.is_draining() is True
    # uvicorn must keep serving until the gateway has actually drained.
    assert server.should_exit is False

    await asyncio.wait_for(started.wait(), timeout=2.0)
    assert server.should_exit is True


@pytest.mark.asyncio
async def test_second_signal_forces_immediate_shutdown(monkeypatch):
    owner = PlexichatServer()
    server = _build_uvicorn_server(None, owner)
    owner.server = server
    pending = asyncio.Event()

    async def _slow_drain(grace_seconds: float = DRAIN_GRACE_SECONDS) -> None:
        await pending.wait()

    monkeypatch.setattr(owner, "_drain_and_stop", _slow_drain)

    server.handle_exit(signal.SIGTERM, None)
    assert server.should_exit is False

    # Second signal: the drain is already in progress, so uvicorn's shutdown
    # semantics (and force-exit for a repeated SIGINT) take over.
    server.handle_exit(signal.SIGTERM, None)
    assert server.should_exit is True

    pending.set()  # let the drain task finish


@pytest.mark.asyncio
async def test_drain_notifies_then_closes_gateway(monkeypatch):
    owner = PlexichatServer()
    server = _build_uvicorn_server(None, owner)
    owner.server = server
    calls = []

    async def _notify(message: str = "Server shutting down") -> None:
        calls.append("notify")

    monkeypatch.setattr(owner, "notify_clients_shutdown", _notify)

    import src.api.websocket as websocket_module

    monkeypatch.setattr(websocket_module, "is_setup", lambda: True)

    async def _close(**kwargs):
        calls.append(("close", kwargs))
        return 0

    monkeypatch.setattr(websocket_module, "close_all_connections", _close)

    await owner._drain_and_stop(grace_seconds=0)

    assert calls[0] == "notify"
    assert calls[1][0] == "close"
    assert calls[1][1]["notify_first"] is False
    assert server.should_exit is True


@pytest.mark.asyncio
async def test_drain_still_exits_when_gateway_close_fails(monkeypatch):
    owner = PlexichatServer()
    server = _build_uvicorn_server(None, owner)
    owner.server = server

    async def _notify(message: str = "Server shutting down") -> None:
        raise RuntimeError("version state unavailable")

    monkeypatch.setattr(owner, "notify_clients_shutdown", _notify)

    import src.api.websocket as websocket_module

    monkeypatch.setattr(websocket_module, "is_setup", lambda: True)

    async def _close(**kwargs):
        raise RuntimeError("sockets stuck")

    monkeypatch.setattr(websocket_module, "close_all_connections", _close)

    await owner._drain_and_stop(grace_seconds=0)

    # A failed drain must never leave the process hanging forever.
    assert server.should_exit is True


@pytest.mark.asyncio
async def test_gateway_refuses_new_connection_while_draining(monkeypatch):
    """A draining node must not accept (and migrate) new gateway sockets.

    Readiness 503 only removes the node once the load balancer notices; with a
    sticky session a reconnect can still land here during that window. A
    RESUME would then move the session's ownership onto a process that is
    about to exit, forcing another disconnect and a second handoff. The socket
    is refused before it is registered, with the retry-able SERVER_SHUTDOWN
    code the drain already uses for existing connections.
    """
    drain.mark_draining()

    manager = SessionManager()
    websocket = MagicMock()
    websocket.client = SimpleNamespace(host="203.0.113.9")
    websocket.headers = {}
    websocket.accept = AsyncMock()
    websocket.close = AsyncMock()

    monkeypatch.setattr(api, "is_self_test_request", lambda ws: False)
    monkeypatch.setattr(handshake_mod, "validate_handshake", lambda ws, **kw: None)
    dispatcher = MagicMock()
    dispatcher.send_hello = AsyncMock()
    monkeypatch.setattr(
        gateway_mod,
        "_get_modules",
        lambda: (manager, dispatcher, None, None, None),
    )

    await gateway_mod.gateway_endpoint(websocket)

    websocket.accept.assert_awaited_once()
    websocket.close.assert_awaited_once()
    assert websocket.close.await_args.kwargs["code"] == int(
        gateway_mod.GatewayCloseCode.SERVER_SHUTDOWN
    )
    # No registry entry, HELLO or heartbeat task for a refused socket.
    assert manager._connections == {}
    dispatcher.send_hello.assert_not_awaited()
