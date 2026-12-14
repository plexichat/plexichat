"""A subclass session watermark must heal to a plain int before it seeds the ceiling.

``GatewayDispatcher.replay_events`` now requires ``type(ceiling) is int``:
an int subclass (an IntEnum, or a subclass overriding comparisons) is
discarded and the replay widens to the whole bounded buffer, re-sending
frames already delivered live on the resumed socket. ``resume_session``
seeds ``connection.resume_replay_ceiling`` from ``session.sequence``
after reconciling it via ``Session._raise_sequence_to_buffered_max`` --
but that heal only required ``isinstance``-int, so a subclass mark
installed by ``add_replay_event`` / the ``record_event`` fold / a
hydrated buffer's ``max`` fold survived verbatim, seeded a subclass
ceiling, and silently disabled the bound. Only a plain int survives the
heal now; a subclass mark heals from the newest buffered plain-int
frame, exactly like the bool/float/str marks it already healed.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.opcodes import GatewayOpcode
from src.api.websocket.session import Session

pytestmark = pytest.mark.unit


class _IntSubclass(int):
    """Honest int subclass -- passes ``isinstance`` but is not a plain int."""


def _frame(sequence, marker):
    return {"op": 0, "t": "TEST", "s": sequence, "d": {"n": marker}}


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


def test_subclass_current_mark_heals_to_plain_buffered_max():
    session = Session(
        session_id="sid",
        user_id=101,
        sequence=_IntSubclass(2),
        replay_events=[_frame(1, "a"), _frame(2, "b")],
    )

    assert type(session.sequence) is int
    assert session.sequence == 2


def test_subclass_buffered_s_does_not_raise_watermark():
    session = Session(
        session_id="sid",
        user_id=101,
        sequence=0,
        replay_events=[_frame(_IntSubclass(9), "sub"), _frame(2, "plain")],
    )

    assert type(session.sequence) is int
    assert session.sequence == 2


@pytest.mark.asyncio
async def test_resume_ceiling_is_plain_int_after_subclass_mark(
    session_manager, dispatcher, authenticated_connection
):
    session_manager.add_connection(authenticated_connection)
    await dispatcher.dispatch_raw(
        authenticated_connection, GatewayOpcode.DISPATCH, {"n": 1}, event_type="TEST"
    )
    await dispatcher.dispatch_raw(
        authenticated_connection, GatewayOpcode.DISPATCH, {"n": 2}, event_type="TEST"
    )
    # A subclass mark installed outside the validated resume path (the
    # add/record folds install whatever ``event["s"]`` carries).
    session = session_manager.get_session(authenticated_connection.session_id)
    session.sequence = _IntSubclass(2)

    second_ws = _socket()
    second = Connection(
        websocket=second_ws,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    assert session_manager.resume_session(second, session.session_id, 0) is not None

    # The ceiling the dispatcher bounds by must be a plain int, or the
    # dispatcher's type-is-int guard discards it and widens the replay.
    assert type(second.resume_replay_ceiling) is int
    assert second.resume_replay_ceiling == 2

    await dispatcher.dispatch_raw(
        second, GatewayOpcode.DISPATCH, {"n": 3}, event_type="TEST"
    )
    second_ws.send_json.reset_mock()

    assert await dispatcher.replay_events(second, 0) == 2
    assert [frame["s"] for frame in _frames(second_ws)] == [1, 2]
