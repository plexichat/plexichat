"""End-to-end RESUME wiring through the gateway receive loop.

``gateway._message_loop`` is the only place that turns a RESUME verdict into
wire frames: it writes ``RESUMED`` and only then hands the client cursor to
``GatewayDispatcher.replay_events``. The handler, session-manager and
dispatcher suites pin each half in isolation; these drive the real
``SessionManager``, ``OpcodeHandler`` and ``GatewayDispatcher`` through one
loop to pin the seam itself:

* a successful RESUME replays exactly the missed frames -- strictly above the
  client cursor and at or below the resume mark -- once each, in sequence
  order, preserving every ``s`` so a gap stays detectable;
* a cursor below the persisted replay floor is answered with
  ``INVALID_SESSION`` (``d: false``) and replays nothing; the loop must not
  fall through to replay for a refused resume.
"""

import json
from types import SimpleNamespace

import pytest

from src.api.websocket import gateway as gateway_mod
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.opcodes import GatewayOpcode

pytestmark = pytest.mark.websocket

USER = 12345


class _RecordingSocket:
    """Receive-scripted, send-recording ASGI websocket double."""

    def __init__(self, *frames):
        self._frames = list(frames)
        self.sent = []
        self.close_calls = []
        self.headers = {"User-Agent": "TestClient/1.0"}
        self.client = SimpleNamespace(host="127.0.0.1")

    async def receive(self):
        if self._frames:
            return self._frames.pop(0)
        return {"type": "websocket.disconnect"}

    async def send_json(self, data):
        self.sent.append(data)
        return True

    async def send_bytes(self, data):  # pragma: no cover - compression off
        self.sent.append(data)
        return True

    async def close(self, code=1000, reason=""):
        self.close_calls.append((code, reason))


def _connection(session_manager, socket):
    conn = Connection(
        websocket=socket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    conn.state = ConnectionState.CONNECTED
    session_manager.add_connection(conn)
    return conn


def _resume_frame(session_id, seq):
    return {
        "type": "websocket.receive",
        "text": json.dumps(
            {
                "op": int(GatewayOpcode.RESUME),
                "d": {
                    "token": "test_token",
                    "session_id": session_id,
                    "seq": seq,
                },
            }
        ),
    }


@pytest.mark.asyncio
async def test_resume_frame_replays_missed_events_once_in_order(
    session_manager, opcode_handler, dispatcher
):
    origin = _connection(session_manager, _RecordingSocket())
    session = session_manager.create_session(origin, USER, 513)
    origin.set_identified(USER, session.session_id, 513)
    for n in range(1, 6):
        assert await dispatcher.dispatch_raw(
            origin, GatewayOpcode.DISPATCH, {"n": n}, event_type="TEST"
        )

    resumer_socket = _RecordingSocket(_resume_frame(session.session_id, 2))
    resumer = _connection(session_manager, resumer_socket)

    await gateway_mod._message_loop(resumer, opcode_handler, dispatcher)

    assert resumer_socket.close_calls == []
    # RESUMED carries the resume mark and is written before any replay frame.
    assert resumer_socket.sent[0] == {"op": 0, "t": "RESUMED", "s": 5, "d": {}}
    replayed = resumer_socket.sent[1:]
    assert [frame["s"] for frame in replayed] == [3, 4, 5]
    assert [frame["d"]["n"] for frame in replayed] == [3, 4, 5]
    assert [frame["t"] for frame in replayed] == ["TEST"] * 3
    # Exactly once: a repeated ``s`` would mean replay overlapped live
    # delivery, and a missing one would mean an event was silently skipped.
    assert len({frame["s"] for frame in replayed}) == len(replayed)
    assert all(frame["s"] > 2 for frame in replayed)


@pytest.mark.asyncio
async def test_resume_below_floor_answers_invalid_session_without_replay(
    session_manager, opcode_handler, dispatcher
):
    origin = _connection(session_manager, _RecordingSocket())
    session = session_manager.create_session(origin, USER, 513)
    origin.set_identified(USER, session.session_id, 513)
    for n in range(1, 151):
        session_manager.record_event(
            session.session_id, {"op": 0, "t": "TEST", "s": n, "d": {}}
        )
    assert session.replay_floor == 50

    resumer_socket = _RecordingSocket(_resume_frame(session.session_id, 0))
    resumer = _connection(session_manager, resumer_socket)

    await gateway_mod._message_loop(resumer, opcode_handler, dispatcher)

    # The refusal is the whole wire exchange: no RESUMED and no partial
    # replay of the frames that already left the window.
    assert resumer_socket.sent == [{"op": 9, "d": False}]
    assert resumer_socket.close_calls == []
    assert resumer.is_authenticated is False
    # The target session was neither moved nor torn down by the refusal.
    assert session_manager.get_session(session.session_id) is session
    assert session.connection_id == origin.connection_id
