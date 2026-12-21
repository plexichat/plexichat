"""Tests for gateway heartbeat handling."""

import time
from types import SimpleNamespace

import pytest

from src.api.websocket import gateway as gateway_mod
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.handlers import INBOUND_RATE_LIMITS
from src.api.websocket.opcodes import GatewayCloseCode, GatewayOpcode
from src.api.websocket.session import SessionManager


class TestHeartbeatHandler:
    """Tests for HEARTBEAT opcode handling."""

    @pytest.mark.asyncio
    async def test_heartbeat_returns_ack(self, opcode_handler, connection):
        """Test heartbeat returns ACK."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            42,
        )

        assert response_op == GatewayOpcode.HEARTBEAT_ACK
        assert close_code is None

    @pytest.mark.asyncio
    async def test_heartbeat_updates_last_heartbeat(self, opcode_handler, connection):
        """Test heartbeat updates last_heartbeat timestamp."""
        old_heartbeat = connection.last_heartbeat
        time.sleep(0.01)

        await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            42,
        )

        assert connection.last_heartbeat > old_heartbeat

    @pytest.mark.asyncio
    async def test_heartbeat_resets_missed_count(self, opcode_handler, connection):
        """Test heartbeat resets missed heartbeat count."""
        connection.missed_heartbeats = 3

        await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            42,
        )

        assert connection.missed_heartbeats == 0

    @pytest.mark.asyncio
    async def test_heartbeat_with_null_data(self, opcode_handler, connection):
        """Test heartbeat with null data still works."""
        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            None,
        )

        assert response_op == GatewayOpcode.HEARTBEAT_ACK
        assert close_code is None

    @pytest.mark.asyncio
    async def test_heartbeat_with_sequence_data(self, opcode_handler, connection):
        """Test heartbeat with sequence number data."""
        connection.sequence = 100

        response_op, response_data, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            100,
        )

        assert response_op == GatewayOpcode.HEARTBEAT_ACK

    @pytest.mark.asyncio
    async def test_heartbeat_updates_receipt_timestamp(
        self, opcode_handler, connection
    ):
        """The handler records the receipt; the sender stamps the ACK.

        Agent 38 F7: stamping the ACK inside the handler made latency_ms the
        gap between two back-to-back clock reads. See
        ``TestHeartbeatAckTiming`` for the sender-side contract.
        """
        old_receipt = connection.last_heartbeat
        time.sleep(0.01)

        await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            42,
        )

        assert connection.last_heartbeat > old_receipt


class TestHeartbeatInterval:
    """Tests for heartbeat interval configuration."""

    def test_session_manager_heartbeat_interval(self, session_manager):
        """Test session manager has heartbeat interval."""
        assert session_manager.heartbeat_interval_ms == 45000

    def test_connection_heartbeat_interval(self, connection):
        """Test connection has heartbeat interval."""
        assert connection.heartbeat_interval_ms == 45000


class TestHeartbeatAlive:
    """Tests for heartbeat-based alive detection."""

    def test_connection_alive_within_interval(self, connection):
        """Test connection is alive within heartbeat interval."""
        connection.state = ConnectionState.READY
        connection.last_heartbeat = time.monotonic()
        assert connection.is_alive is True

    def test_connection_not_alive_after_timeout(self, connection):
        """Test connection is not alive after timeout."""
        connection.state = ConnectionState.READY
        timeout = (connection.heartbeat_interval_ms / 1000) * 2 + 1
        connection.last_heartbeat = time.monotonic() - timeout
        assert connection.is_alive is False

    def test_connection_alive_at_boundary(self, connection):
        """Test connection alive at timeout boundary."""
        connection.state = ConnectionState.READY
        timeout = (connection.heartbeat_interval_ms / 1000) * 2 - 1
        connection.last_heartbeat = time.monotonic() - timeout
        assert connection.is_alive is True


class TestHeartbeatLatency:
    """Tests for heartbeat latency calculation."""

    def test_latency_positive(self, connection):
        """Test latency is positive."""
        connection.last_heartbeat = time.monotonic()
        time.sleep(0.01)
        connection.record_heartbeat_ack()
        assert connection.latency_ms > 0

    def test_latency_reasonable(self, connection):
        """Test latency is reasonable."""
        connection.last_heartbeat = time.monotonic()
        time.sleep(0.05)
        connection.record_heartbeat_ack()
        latency = connection.latency_ms
        # Latency must track the real elapsed interval. Bounds are deliberately
        # wide because a 50ms sleep can overshoot under CI load: only a genuine
        # mis-measurement (wrong units / stale value) may fail this.
        assert latency >= 25
        assert latency < 5000


class TestMissedHeartbeats:
    """Tests for missed heartbeat tracking."""

    def test_missed_heartbeats_initial(self, connection):
        """Test missed heartbeats starts at 0."""
        assert connection.missed_heartbeats == 0

    def test_missed_heartbeats_increment(self, connection):
        """Test missed heartbeats can be incremented."""
        connection.missed_heartbeats += 1
        assert connection.missed_heartbeats == 1
        connection.missed_heartbeats += 1
        assert connection.missed_heartbeats == 2

    def test_heartbeat_resets_missed(self, connection):
        """Test heartbeat resets missed count."""
        connection.missed_heartbeats = 5
        connection.record_heartbeat()
        assert connection.missed_heartbeats == 0


class TestHeartbeatAckTiming:
    """Agent 38 F7: the ACK timestamp must be recorded by the SENDER.

    Recording it inside the handler made ``latency_ms`` the gap between two
    back-to-back clock reads (always ~0). It is now written only after the
    HEARTBEAT_ACK frame is actually sent.
    """

    @pytest.mark.asyncio
    async def test_handler_does_not_record_the_ack_timestamp(
        self, opcode_handler, connection
    ):
        before = connection.last_heartbeat_ack

        response_op, _, close_code = await opcode_handler.handle(
            connection,
            GatewayOpcode.HEARTBEAT,
            42,
        )

        assert response_op == GatewayOpcode.HEARTBEAT_ACK
        assert close_code is None
        assert connection.last_heartbeat_ack == before, (
            "the handler must not stamp the ACK; the sender records it after "
            "the frame is written"
        )

    @pytest.mark.asyncio
    async def test_dispatcher_records_ack_after_sending(self, dispatcher, connection):
        before = connection.last_heartbeat_ack
        time.sleep(0.005)

        sent = await dispatcher.send_heartbeat_ack(connection)

        assert sent is True
        assert connection.last_heartbeat_ack > before, (
            "send_heartbeat_ack must stamp the ACK timestamp once sent"
        )


class TestHeartbeatIntervalNegotiation:
    """HELLO is the single source of truth for the heartbeat cadence."""

    @pytest.mark.asyncio
    async def test_hello_advertises_the_configured_interval_verbatim(
        self, mock_websocket
    ):
        """No jitter/rounding: the client schedules against this exact value."""
        session_manager = SessionManager(heartbeat_interval_ms=15000)
        dispatcher = GatewayDispatcher(session_manager=session_manager)
        connection = Connection(
            websocket=mock_websocket,
            connection_id="negotiated-interval",
            heartbeat_interval_ms=session_manager.heartbeat_interval_ms,
        )

        assert await dispatcher.send_hello(connection) is True

        sent = mock_websocket.send_json.await_args.args[0]
        assert sent == {
            "op": int(GatewayOpcode.HELLO),
            "d": {"heartbeat_interval": 15000},
        }
        # The liveness timeout is derived from the same negotiated value the
        # client received, never from a hard-coded default.
        assert connection.heartbeat_interval_ms == sent["d"]["heartbeat_interval"]


class TestFirstHeartbeatTiming:
    """A client gets two full intervals before it is considered a zombie."""

    @pytest.mark.parametrize("interval_ms", [1000, 15000, 45000])
    def test_liveness_boundary_is_two_negotiated_intervals(
        self, connection, interval_ms
    ):
        connection.state = ConnectionState.READY
        connection.heartbeat_interval_ms = interval_ms
        interval = interval_ms / 1000

        # One interval in (the first heartbeat may still be in flight): alive.
        connection.last_heartbeat = time.monotonic() - interval
        assert connection.is_alive is True

        # At twice the interval the socket is a zombie (strict boundary).
        connection.last_heartbeat = time.monotonic() - (2 * interval)
        assert connection.is_alive is False


class TestHeartbeatMonitor:
    """Deterministic pins of the zombie-detection loop (no real waiting)."""

    @staticmethod
    def _ready_connection(mock_websocket, interval_ms=50):
        connection = Connection(
            websocket=mock_websocket,
            connection_id="heartbeat-monitor",
            heartbeat_interval_ms=interval_ms,
        )
        connection.state = ConnectionState.READY
        connection.user_id = 7
        return connection

    @pytest.mark.asyncio
    async def test_two_consecutive_misses_close_with_session_timed_out(
        self, monkeypatch, mock_websocket
    ):
        connection = self._ready_connection(mock_websocket)
        connection.last_heartbeat = time.monotonic() - 10
        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)

        monkeypatch.setattr(gateway_mod, "asyncio", SimpleNamespace(sleep=fake_sleep))

        await gateway_mod._heartbeat_monitor(connection, SimpleNamespace())

        assert sleeps == [0.05, 0.05], (
            "one missed check must be tolerated; the close happens on the second"
        )
        mock_websocket.close.assert_awaited_once_with(
            code=int(GatewayCloseCode.SESSION_TIMED_OUT),
            reason="Session timed out",
        )
        assert connection.state == ConnectionState.DISCONNECTED

    @pytest.mark.asyncio
    async def test_heartbeat_between_misses_resets_the_count(
        self, monkeypatch, mock_websocket
    ):
        connection = self._ready_connection(mock_websocket)
        connection.last_heartbeat = time.monotonic() - 10
        sleeps = []

        class _StopMonitor(Exception):
            pass

        async def fake_sleep(delay):
            sleeps.append(delay)
            if len(sleeps) == 2:
                # A heartbeat lands between the first miss and the next check.
                connection.record_heartbeat()
            elif len(sleeps) == 3:
                raise _StopMonitor

        monkeypatch.setattr(gateway_mod, "asyncio", SimpleNamespace(sleep=fake_sleep))

        with pytest.raises(_StopMonitor):
            await gateway_mod._heartbeat_monitor(connection, SimpleNamespace())

        assert sleeps == [0.05, 0.05, 0.05]
        mock_websocket.close.assert_not_awaited()
        assert connection.missed_heartbeats == 0


class TestHeartbeatThrottle:
    """Excess heartbeats are dropped without keeping a zombie alive."""

    @pytest.mark.asyncio
    async def test_over_budget_heartbeat_does_not_refresh_liveness(
        self, opcode_handler, connection
    ):
        budget, _window = INBOUND_RATE_LIMITS[int(GatewayOpcode.HEARTBEAT)]
        for _ in range(budget):
            op, _, close_code = await opcode_handler.handle(
                connection, GatewayOpcode.HEARTBEAT, None
            )
            assert op == GatewayOpcode.HEARTBEAT_ACK
            assert close_code is None

        # The socket already looks half-dead; a throttled flood must not
        # reset the miss counter or pretend a fresh heartbeat arrived.
        connection.missed_heartbeats = 1
        last_heartbeat = connection.last_heartbeat
        last_ack = connection.last_heartbeat_ack

        result = await opcode_handler.handle(
            connection, GatewayOpcode.HEARTBEAT, None
        )

        assert result == (None, None, None), "excess frames are dropped, not closed"
        assert connection.last_heartbeat == last_heartbeat
        assert connection.last_heartbeat_ack == last_ack
        assert connection.missed_heartbeats == 1


class TestHeartbeatSequence:
    """The heartbeat ``d`` is the client's cursor, never the server's mark."""

    @pytest.mark.asyncio
    async def test_heartbeat_sequence_payload_is_convention_only(
        self, opcode_handler, connection
    ):
        # Post-RESUME state: the socket counter and replay ceiling were seeded
        # from the session. A client-supplied heartbeat mark must not move
        # either one, or replay would rewind/duplicate frames.
        connection.sequence = 42
        connection.resume_replay_ceiling = 42

        for client_mark in (0, 7, 42, 999, None):
            op, _, close_code = await opcode_handler.handle(
                connection, GatewayOpcode.HEARTBEAT, client_mark
            )
            assert op == GatewayOpcode.HEARTBEAT_ACK
            assert close_code is None
            assert connection.sequence == 42
            assert connection.resume_replay_ceiling == 42
