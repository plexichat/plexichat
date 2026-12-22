"""Fan-out derives the replay scope once per event, not once per viewer.

``_build_dispatch_payload`` derived the replay verdict from the Event inside
the per-recipient loop even though ``dispatch_event`` had already derived the
very same viewer-independent verdict for its live-authority gate. A 200-socket
fan-out repeated the envelope-id coercion 200 times. The observable counter is
the number of ``_event_replay_scope`` calls; the recorded scope and the
per-viewer frames are asserted so the RESUME re-check is not weakened.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import src.api.websocket.dispatcher as disp
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.intents import ALL_INTENTS
from src.core.events.models import Event
from src.core.events.types import EventType

CHANNEL_ID = 99


def _event():
    # Production reaction/read-receipt shape: the private channel id lives only
    # in ``d``; Event routing fields are unset, so scope derivation does work.
    return Event(
        event_type=EventType.MESSAGE_REACTION_ADD,
        data={
            "user_id": "7",
            "message_id": "500",
            "channel_id": str(CHANNEL_ID),
            "emoji": "🔥",
        },
    )


def _connections(n):
    conns = []
    for i in range(n):
        conn = MagicMock()
        conn.connection_id = f"c{i}"
        conn.intents = int(ALL_INTENTS)
        # A live authenticated socket always has a user id; the LIVE gate
        # rejects a missing one (fail closed), so model a real connection.
        conn.user_id = i
        conn.is_selftest = True
        conn.is_authenticated = True
        conn.session_id = f"s{i}"
        seq = [0]

        def _incr(_seq=seq):
            _seq[0] += 1
            return _seq[0]

        conn.increment_sequence.side_effect = _incr
        # Model a write-through socket: no batcher enqueue surface, so the
        # dispatcher uses the awaitable send_json path this test asserts on.
        conn.send_json_nowait = None
        conn.send_json = AsyncMock(return_value=True)
        conns.append(conn)
    return conns


class _RecordingSessionManager:
    def __init__(self, connections):
        self._connections = connections
        self.recorded = {}

    def get_connections_for_users(self, user_ids):
        return list(self._connections)

    def record_event(self, session_id, event, *, authz_scope=None):
        self.recorded[session_id] = (event, authz_scope)


def _counting_scope():
    real = disp._event_replay_scope
    calls = []

    def counting(event):
        calls.append(event)
        return real(event)

    return calls, patch.object(disp, "_event_replay_scope", side_effect=counting)


@pytest.mark.asyncio
async def test_dispatch_event_derives_replay_scope_once():
    """A multi-viewer fan-out derives the viewer-independent verdict exactly once."""
    conns = _connections(6)
    sm = _RecordingSessionManager(conns)
    dispatcher = GatewayDispatcher(session_manager=sm)
    calls, ctx = _counting_scope()

    with ctx:
        sent = await dispatcher.dispatch_event(_event(), list(range(6)))

    assert sent == 6
    assert len(calls) == 1, (
        f"replay scope derived {len(calls)} times for 6 viewers; "
        "the verdict is identical for every viewer"
    )
    # Per-viewer payload shaping is unchanged: every socket gets its own frame,
    # its own sequence, and the correct stamped scope for RESUME re-checks.
    for i, conn in enumerate(conns):
        frame = conn.send_json.call_args[0][0]
        assert frame["s"] == 1  # one event per socket; per-connection sequence
        assert frame["t"] == "MESSAGE_REACTION_ADD"
        assert frame["d"]["channel_id"] == str(CHANNEL_ID)
        _, scope = sm.recorded[f"s{i}"]
        assert scope == (None, CHANNEL_ID)


@pytest.mark.asyncio
async def test_broadcast_to_server_derives_replay_scope_once(monkeypatch):
    """Server broadcasts share the single replay-scope derivation too."""
    conns = _connections(5)
    sm = _RecordingSessionManager(conns)
    dispatcher = GatewayDispatcher(session_manager=sm)
    monkeypatch.setattr(
        dispatcher, "_resolve_server_member_ids", lambda sid: set(range(5))
    )
    calls, ctx = _counting_scope()

    with ctx:
        sent = await dispatcher.broadcast_to_server(1, _event())

    assert sent == 5
    assert len(calls) == 1, f"replay scope derived {len(calls)} times for 5 viewers"
    for i, conn in enumerate(conns):
        frame = conn.send_json.call_args[0][0]
        assert frame["d"]["channel_id"] == str(CHANNEL_ID)
        _, scope = sm.recorded[f"s{i}"]
        assert scope == (None, CHANNEL_ID)
