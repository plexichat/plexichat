"""Regression: RESUME replay must not re-send frames already delivered live.

A resumed socket is registered for live fan-out *before* the gateway replays
the session buffer: ``resume_session`` moves the connection into the user's
connection set and seeds ``connection.sequence`` with the session's
high-water mark, then the gateway sends ``RESUMED`` and only afterwards calls
``replay_events``. Any event dispatched in that window (a normal occurrence
on a busy multi-worker deployment, where a sibling worker's cross-worker
delivery can land on this socket too) is written to the replay buffer *and*
sent live with the next sequence number. The replay then walks the buffer
from the client's ``seq`` and sends that exact frame again -- the same ``s``
twice on one connection.

``resume_session`` now records the high-water mark on the connection and
``replay_events`` stops at it, so the replay window is exactly
``(client seq, resume seq]``: frames the client missed, never frames it has
already been sent.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.opcodes import GatewayOpcode


def _socket():
    """Minimal async transport double for a second gateway connection."""
    websocket = MagicMock()
    websocket.send_json = AsyncMock()
    websocket.send_bytes = AsyncMock()
    websocket.close = AsyncMock()
    websocket.client = SimpleNamespace(host="127.0.0.1")
    websocket.headers = {"User-Agent": "TestClient/1.0"}
    return websocket


def _sent(socket, key):
    return [call.args[0].get(key) for call in socket.send_json.await_args_list]


def _frames(socket):
    return [call.args[0] for call in socket.send_json.await_args_list]


class TestResumeReplayCeiling:
    @pytest.mark.asyncio
    async def test_live_frame_after_resume_is_not_replayed(
        self, session_manager, dispatcher, authenticated_connection
    ):
        first = authenticated_connection
        session_manager.add_connection(first)
        session_id = first.session_id

        # Two frames recorded on the old socket before it went away.
        await dispatcher.dispatch_raw(
            first, GatewayOpcode.DISPATCH, {"n": 1}, event_type="TEST"
        )
        await dispatcher.dispatch_raw(
            first, GatewayOpcode.DISPATCH, {"n": 2}, event_type="TEST"
        )

        # The client reconnects (possibly on this or a sibling worker) and
        # resumes from the beginning.
        second_ws = _socket()
        second = Connection(
            websocket=second_ws,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(second)
        session_manager.resume_session(second, session_id, 0)

        # Live frame dispatched between RESUME and the replay call.
        await dispatcher.dispatch_raw(
            second, GatewayOpcode.DISPATCH, {"n": 3}, event_type="TEST"
        )
        assert _sent(second_ws, "s") == [3]

        second_ws.send_json.reset_mock()
        replayed = await dispatcher.replay_events(second, 0)

        # Only the missed frames are replayed; the live one is not repeated.
        sent = [call.args[0] for call in second_ws.send_json.await_args_list]
        assert [frame["s"] for frame in sent] == [1, 2]
        assert [frame["d"]["n"] for frame in sent] == [1, 2]
        assert replayed == 2

    @pytest.mark.asyncio
    async def test_replay_window_is_strictly_after_the_client_cursor(
        self, session_manager, dispatcher, authenticated_connection
    ):
        """The cursor is exclusive, and the ceiling bounds the upper end."""
        first = authenticated_connection
        session_manager.add_connection(first)
        for n in range(1, 5):
            await dispatcher.dispatch_raw(
                first, GatewayOpcode.DISPATCH, {"n": n}, event_type="TEST"
            )

        second_ws = _socket()
        second = Connection(
            websocket=second_ws,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(second)
        assert session_manager.resume_session(second, first.session_id, 2) is not None

        assert await dispatcher.replay_events(second, 2) == 2
        assert [frame["s"] for frame in _frames(second_ws)] == [3, 4]

        # Already at the ceiling: nothing left to replay.
        second_ws.send_json.reset_mock()
        assert await dispatcher.replay_events(second, 4) == 0
        assert _frames(second_ws) == []

        # Event 4 is still replayed when the client cursor is just below it.
        assert await dispatcher.replay_events(second, 3) == 1
        assert [frame["s"] for frame in _frames(second_ws)] == [4]

    @pytest.mark.asyncio
    async def test_resume_cursor_ahead_of_session_never_rewinds_sequence(
        self, session_manager, dispatcher, authenticated_connection
    ):
        """A client cursor above the persisted sequence is a lower bound.

        The client may have received frames a sibling worker persisted but
        this worker has not. The session must adopt the cursor (never move
        backwards), replay nothing at or below it, and allocate the next live
        sequence above it instead of reusing a number the client already saw.
        """
        first = authenticated_connection
        session_manager.add_connection(first)
        await dispatcher.dispatch_raw(
            first, GatewayOpcode.DISPATCH, {"n": 1}, event_type="TEST"
        )

        second_ws = _socket()
        second = Connection(
            websocket=second_ws,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(second)
        session = session_manager.resume_session(second, first.session_id, 50)
        assert session is not None
        assert session.sequence == 50
        assert second.sequence == 50
        assert second.resume_replay_ceiling == 50

        assert await dispatcher.replay_events(second, 50) == 0
        await dispatcher.dispatch_raw(
            second, GatewayOpcode.DISPATCH, {"n": 2}, event_type="TEST"
        )
        assert _sent(second_ws, "s") == [51]

    @pytest.mark.asyncio
    async def test_replayed_frames_are_byte_identical_to_live_frames(
        self, session_manager, dispatcher, authenticated_connection
    ):
        """Replay must not reshape a frame: same op/t/s/d as the live send."""
        first = authenticated_connection
        session_manager.add_connection(first)
        await dispatcher.dispatch_raw(
            first,
            GatewayOpcode.DISPATCH,
            {"n": 1, "user_id": 1234567890123456789},
            event_type="TEST",
        )
        await dispatcher.dispatch_raw(
            first, GatewayOpcode.DISPATCH, {"n": 2}, event_type="OTHER"
        )
        live = [call.args[0] for call in first.websocket.send_json.await_args_list]

        second_ws = _socket()
        second = Connection(
            websocket=second_ws,
            connection_id=session_manager.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(second)
        assert session_manager.resume_session(second, first.session_id, 0) is not None

        assert await dispatcher.replay_events(second, 0) == 2
        assert _frames(second_ws) == live
