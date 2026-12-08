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

import pytest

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
