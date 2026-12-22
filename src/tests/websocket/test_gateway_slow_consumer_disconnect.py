"""Scaling/DoS regression: a peer that never reads is disconnected, not held.

The outbound queue is bounded and sheds when full, so a stalled consumer can
no longer grow memory without bound. Shedding alone, however, never gives the
connection slot back: a peer that stops reading while still answering
heartbeats keeps its ``Connection``, batch queue, flush task and heartbeat
task alive forever -- one worker slot per socket until the global connection
ceiling refuses healthy clients.

These tests pin the missing half of the policy: after
``MAX_CONSECUTIVE_SEND_TIMEOUTS`` timed-out sends (any successful write resets
the count) the connection is closed with a resumable gateway code, which lets
a merely-stalled client reconnect and RESUME while releasing every
per-connection object on this worker.
"""

import asyncio
import time

import pytest

from src.api.websocket.connection import (
    MAX_CONSECUTIVE_SEND_TIMEOUTS,
    Connection,
    ConnectionState,
)
from src.api.websocket.opcodes import GatewayCloseCode


class _StalledWebSocket:
    """ASGI-like socket whose sends stall until ``release`` is set."""

    def __init__(self) -> None:
        self.stall = True
        self.release = asyncio.Event()
        self.sent = []
        self.closed = []
        self.send_cancelled = 0

    async def _send(self, data) -> None:
        self.sent.append(data)
        if not self.stall:
            return
        try:
            await self.release.wait()
        except asyncio.CancelledError:
            self.send_cancelled += 1
            raise

    async def send_json(self, data) -> None:
        await self._send(data)

    async def send_bytes(self, data) -> None:
        await self._send(data)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed.append((code, reason))


@pytest.mark.asyncio
async def test_consecutive_send_timeouts_disconnect_slow_consumer():
    """Crossing the timeout threshold closes the socket and marks it dead."""
    ws = _StalledWebSocket()
    connection = Connection(websocket=ws, connection_id="slow-disc-1")
    connection.state = ConnectionState.READY
    connection._send_timeout = 0.02

    for _ in range(MAX_CONSECUTIVE_SEND_TIMEOUTS):
        assert await connection._write_frames([{"op": 1, "s": 1}]) is False

    # The threshold is enforced by the writer itself: no heartbeat tick or
    # external sweep is needed to notice the stall.
    assert connection.state is ConnectionState.DISCONNECTING
    task = connection._slow_consumer_close_task
    assert task is not None
    await asyncio.wait_for(task, timeout=1.0)

    assert connection.state is ConnectionState.DISCONNECTED
    assert ws.closed, "stalled peer was never closed"
    assert ws.closed[0][0] == int(GatewayCloseCode.SESSION_TIMED_OUT)
    # The close code is resumable, so the client can reconnect and RESUME.
    from src.api.websocket.opcodes import is_resumable

    assert is_resumable(ws.closed[0][0]) is True

    ws.release.set()


@pytest.mark.asyncio
async def test_successful_send_resets_consecutive_timeout_counter():
    """Only *consecutive* timeouts count; one accepted frame starts over."""
    ws = _StalledWebSocket()
    connection = Connection(websocket=ws, connection_id="slow-disc-2")
    connection.state = ConnectionState.READY
    connection._send_timeout = 0.02

    assert await connection._write_frames([{"op": 1}]) is False
    assert connection._consecutive_send_timeouts == 1

    # The peer catches up for one frame: the counter must reset.
    ws.stall = False
    assert await connection._write_frames([{"op": 1}]) is True
    assert connection._consecutive_send_timeouts == 0

    # A new isolated timeout is below the threshold again.
    ws.stall = True
    assert await connection._write_frames([{"op": 1}]) is False
    assert connection._consecutive_send_timeouts == 1
    assert connection.state is ConnectionState.READY
    assert connection._slow_consumer_close_task is None

    ws.release.set()


@pytest.mark.asyncio
async def test_stalled_consumers_are_shed_at_scale_with_bounded_queues():
    """Many non-reading peers: queues stay bounded and every slot is freed."""
    count = 100
    queue_size = 16
    entries = []
    for i in range(count):
        ws = _StalledWebSocket()
        connection = Connection(websocket=ws, connection_id=f"slow-scale-{i}")
        connection.state = ConnectionState.READY
        connection._send_timeout = 0.005
        batcher = connection.enable_batching(
            queue_size=queue_size, flush_interval=0.001, max_batch=8
        )
        entries.append((connection, ws, batcher))

    max_pending = 0
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline and not all(
        c.state is ConnectionState.DISCONNECTED for c, _, _ in entries
    ):
        # Keep offering frames past the bound: a stalled peer must shed, not
        # grow its queue, and the stall counter must eventually fire.
        for connection, _, _ in entries:
            connection.send_json_nowait({"op": 0, "d": "x" * 64})
        max_pending = max(max_pending, max(b.pending for _, _, b in entries))
        await asyncio.sleep(0.005)

    assert max_pending <= queue_size, "outbound queue grew past its bound"
    for connection, ws, batcher in entries:
        assert connection.state is ConnectionState.DISCONNECTED
        assert connection._send_timeouts >= MAX_CONSECUTIVE_SEND_TIMEOUTS
        if connection._slow_consumer_close_task is not None:
            await asyncio.wait_for(connection._slow_consumer_close_task, timeout=2.0)
        assert ws.closed and ws.closed[0][0] == int(GatewayCloseCode.SESSION_TIMED_OUT)
        # Teardown releases the queued frames instead of retaining them.
        await connection.stop_batching()
        assert batcher.pending == 0
