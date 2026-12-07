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
