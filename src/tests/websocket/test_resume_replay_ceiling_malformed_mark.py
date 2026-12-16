"""A malformed resume-replay ceiling must not crash or mis-window replay.

``resume_session`` records the session high-water mark on the connection as
``resume_replay_ceiling`` and ``GatewayDispatcher.replay_events`` stops the
replay at it, so a frame already delivered live on the resumed socket is
never sent twice. The ceiling check trusted the mark verbatim: it only
type-guarded the *frame's* ``s``, so a malformed ceiling assigned outside
the validated resume path --

- ``"2"`` / ``[2]`` raised ``TypeError`` mid-replay,
- ``True`` was silently read as ``1`` and dropped missed frames,
- ``2.0`` was coerced to ``2``,
- ``NaN`` / ``inf`` disabled the ceiling by accident (every comparison
  is False), replaying frames already delivered live on this socket,
- ``-1`` silently replayed nothing (missed frames lost),

even though every sibling consumer of a sequence mark (the client offset
in ``Session.get_replay_events``, the session watermark at resume/merge/
persist) already requires a plain non-negative int and fails safe by
widening the bounded replay window. Only a plain non-negative int ceiling
may bound the window; anything else is treated like the ``None`` ceiling
of a direct replay caller that never resumed.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.opcodes import GatewayOpcode


def _socket():
    websocket = MagicMock()
    websocket.send_json = AsyncMock()
    websocket.send_bytes = AsyncMock()
    websocket.close = AsyncMock()
    websocket.client = SimpleNamespace(host="127.0.0.1")
    websocket.headers = {"User-Agent": "TestClient/1.0"}
    return websocket


def _frames(socket):
    return [call.args[0] for call in socket.send_json.await_args_list]


class _IntSubclass(int):
    """Honest int subclass -- passes ``isinstance`` but is not a plain int."""


class _LyingInt(int):
    """Int subclass whose comparisons always report 'not beyond'."""

    def __lt__(self, other):
        return False

    def __gt__(self, other):
        return False


async def _setup_resumed_with_live_frame(session_manager, dispatcher, first):
    """Buffer s=1,2 pre-resume and s=3 delivered live after it (ceiling=2)."""
    session_manager.add_connection(first)
    await dispatcher.dispatch_raw(
        first, GatewayOpcode.DISPATCH, {"n": 1}, event_type="TEST"
    )
    await dispatcher.dispatch_raw(
        first, GatewayOpcode.DISPATCH, {"n": 2}, event_type="TEST"
    )
    second_ws = _socket()
    second = Connection(
        websocket=second_ws,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    assert session_manager.resume_session(second, first.session_id, 0) is not None
    assert second.resume_replay_ceiling == 2
    # Live frame on the resumed socket; the ceiling exists to keep the
    # replay from sending this exact ``s`` a second time.
    await dispatcher.dispatch_raw(
        second, GatewayOpcode.DISPATCH, {"n": 3}, event_type="TEST"
    )
    second_ws.send_json.reset_mock()
    return second, second_ws


class TestResumeReplayCeilingMalformedMark:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "malformed_ceiling",
        [
            "2",
            True,
            2.0,
            float("nan"),
            float("inf"),
            -1,
            [2],
            _IntSubclass(2),
            _LyingInt(2),
        ],
    )
    async def test_malformed_ceiling_replays_bounded_buffer(
        self,
        session_manager,
        dispatcher,
        authenticated_connection,
        malformed_ceiling,
    ):
        second, second_ws = await _setup_resumed_with_live_frame(
            session_manager, dispatcher, authenticated_connection
        )
        # Assigned outside the validated resume path, like the malformed
        # session watermarks the sibling boundary tests mutate directly.
        second.resume_replay_ceiling = malformed_ceiling

        replayed = await dispatcher.replay_events(second, 0)

        # Fail safe by widening to the bounded buffer (the ``None``-ceiling
        # behaviour): no crash, no frame silently dropped by a bogus mark.
        assert [frame["s"] for frame in _frames(second_ws)] == [1, 2, 3]
        assert replayed == 3

    @pytest.mark.asyncio
    async def test_plain_int_ceiling_still_bounds_replay(
        self, session_manager, dispatcher, authenticated_connection
    ):
        second, second_ws = await _setup_resumed_with_live_frame(
            session_manager, dispatcher, authenticated_connection
        )

        assert await dispatcher.replay_events(second, 0) == 2
        assert [frame["s"] for frame in _frames(second_ws)] == [1, 2]

        # ``None`` remains the documented no-ceiling case for direct callers.
        second_ws.send_json.reset_mock()
        second.resume_replay_ceiling = None
        assert await dispatcher.replay_events(second, 0) == 3
        assert [frame["s"] for frame in _frames(second_ws)] == [1, 2, 3]

    @pytest.mark.asyncio
    async def test_frame_with_lying_int_subclass_sequence_is_withheld(
        self, session_manager, dispatcher, authenticated_connection
    ):
        second, second_ws = await _setup_resumed_with_live_frame(
            session_manager, dispatcher, authenticated_connection
        )
        assert second.resume_replay_ceiling == 2
        # A frame whose ``s`` is an int subclass with lying comparisons
        # sits above the ceiling but reports itself below it; appended
        # directly to the buffer (outside ``add_replay_event``), it must
        # not be replayed -- only a plain-int ``s`` can be proven
        # in-window, so the frame is withheld fail-closed.
        session = session_manager.get_session(second.session_id)
        session.replay_events.append(
            {"op": 0, "t": "TEST", "s": _LyingInt(4), "d": {"n": 99}}
        )

        replayed = await dispatcher.replay_events(second, 0)

        assert replayed == 2
        assert [frame["s"] for frame in _frames(second_ws)] == [1, 2]
