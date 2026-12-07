"""An unauthenticated gateway socket must not live forever on heartbeats.

The pre-auth connection cap bounds how many anonymous sockets exist, but not
how long one is held: a peer that never sends IDENTIFY/RESUME can keep a
socket alive indefinitely by answering heartbeats, pinning a Connection, its
batch queue and its heartbeat task on a publicly reachable path.
``gateway._heartbeat_monitor`` now enforces an IDENTIFY deadline as well, so
the hold time -- not just the count -- is bounded.

Assertions are scalar/attribute based; the only waiter is bounded by
``asyncio.wait_for``.
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest

from src.api.websocket import gateway as gateway_mod
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.opcodes import GatewayCloseCode


class _FakeWebSocket:
    def __init__(self) -> None:
        self.closed = []

    async def close(self, code=1000, reason=""):
        self.closed.append((int(code), reason))


class _HeartbeatingConnection(Connection):
    """A pre-auth peer that keeps answering heartbeats forever."""

    @property
    def is_alive(self) -> bool:
        return True


def _preauth_connection(age: float, heartbeat_interval_ms: int = 10):
    connection = _HeartbeatingConnection(
        websocket=_FakeWebSocket(),
        connection_id="preauth-deadline",
        heartbeat_interval_ms=heartbeat_interval_ms,
    )
    connection.state = ConnectionState.CONNECTED
    connection.connected_at = time.monotonic() - age
    connection.last_heartbeat = time.monotonic()
    return connection


def test_deadline_boundary_only_applies_before_authentication():
    connection = _preauth_connection(age=0)
    start = connection.connected_at
    timeout = gateway_mod.IDENTIFY_TIMEOUT_SECONDS

    assert (
        gateway_mod._identify_deadline_exceeded(connection, now=start + timeout - 0.001)
        is False
    )
    assert (
        gateway_mod._identify_deadline_exceeded(connection, now=start + timeout) is True
    )

    # A READY socket is a legitimate long-lived session, never deadline-closed.
    connection.user_id = 7
    connection.state = ConnectionState.READY
    assert (
        gateway_mod._identify_deadline_exceeded(connection, now=start + 10 * timeout)
        is False
    )


@pytest.mark.asyncio
async def test_heartbeat_monitor_closes_preauth_socket_at_deadline():
    connection = _preauth_connection(age=3600)

    # On the unfixed tree the monitor loops forever for a peer that keeps
    # heartbeating (``is_alive`` is always True), so ``wait_for`` is the gate.
    await asyncio.wait_for(
        gateway_mod._heartbeat_monitor(connection, SimpleNamespace()),
        timeout=5,
    )

    assert connection.websocket.closed == [
        (int(GatewayCloseCode.NOT_AUTHENTICATED), "Not authenticated")
    ]
    assert connection.state == ConnectionState.DISCONNECTED
