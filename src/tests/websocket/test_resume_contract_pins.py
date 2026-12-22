"""Gateway RESUME contract pins.

Targets the corners of the RESUME contract the existing resume suites did not
cover:

* replay is emitted in sequence order even when a peer-written snapshot lists
  the bounded buffer out of order, and the bounded window keeps the NEWEST
  frames instead of the last ones in source order;
* a sequence gap from a frame the buffer could never serve (an oversized
  frame) raises the replay floor: a cursor below it is refused with
  ``INVALID_SESSION`` and a cursor at it is served from the remaining window;
* ephemeral ``PRESENCE_UPDATE`` / ``TYPING_START`` frames that are no longer
  authorized at RESUME time (privileged intent stripped, channel access lost)
  are not replayed;
* ``RESUME`` is throttled at exactly 5 frames per 10 s, drops excess frames
  without closing the socket, and refills only after the window elapsed.
"""

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

import src.api.websocket.handlers as handlers_mod
from src.api.websocket.connection import Connection
from src.api.websocket.handlers import INBOUND_RATE_LIMITS, OpcodeHandler
from src.api.websocket.opcodes import GatewayOpcode
from src.api.websocket.session import (
    MAX_REPLAY_EVENT_BYTES,
    Session,
    SessionManager,
)
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

pytestmark = pytest.mark.websocket

SID = "deadbeefdeadbeef"
USER = 4242


def _connection(session_manager, mock_websocket):
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    return conn


def _shared_payload(**overrides):
    now = time.time()
    payload = {
        "session_id": SID,
        "user_id": USER,
        "sequence": 3,
        "intents": 1,
        "created_at_epoch": now,
        "last_activity_epoch": now,
        "replay_events": [],
        "v": 1,
    }
    payload.update(overrides)
    return payload


# === Replay order ==========================================================


class TestReplaySequenceOrder:
    def test_hydrated_shuffled_snapshot_replays_in_sequence_order(self):
        """A peer-written buffer is replayed by ``s``, not by source order."""
        manager = SessionManager()
        session = manager._decode_shared_session(
            SID,
            _shared_payload(
                replay_events=[
                    {"s": 3, "t": "THREE"},
                    {"s": 1, "t": "ONE"},
                    {"s": 2, "t": "TWO"},
                ]
            ),
        )

        assert session is not None
        assert [event["s"] for event in session.replay_events] == [1, 2, 3]
        assert [event["s"] for event in session.get_replay_events(0)] == [1, 2, 3]

    def test_shuffled_buffer_window_keeps_newest_sequences(self):
        """Eviction must drop the oldest ``s``, not the first list entry."""
        session = Session(
            session_id=SID,
            user_id=USER,
            max_replay_events=2,
            replay_events=[
                {"s": 3, "t": "THREE"},
                {"s": 1, "t": "ONE"},
                {"s": 2, "t": "TWO"},
            ],
        )

        # The newest two frames survive; the source-order head (3) is not
        # silently evicted while stale frames are kept.
        assert [event["s"] for event in session.replay_events] == [2, 3]
        assert session.replay_floor == 1
        assert session.can_replay_from(1) is True
        assert session.can_replay_from(0) is False

    def test_get_replay_events_orders_directly_mutated_buffer(self):
        """Final read-path backstop: emission order is always by ``s``."""
        session = Session(session_id=SID, user_id=USER, sequence=3)
        session.replay_events.extend(
            [{"s": 3, "t": "THREE"}, {"s": 1, "t": "ONE"}, {"s": 2, "t": "TWO"}]
        )

        assert [event["s"] for event in session.get_replay_events(0)] == [1, 2, 3]


# === Sequence gaps and the replay floor ====================================


class TestReplayGapFloor:
    @pytest.mark.asyncio
    async def test_oversized_gap_refuses_resume_below_floor_and_serves_at_floor(
        self,
        opcode_handler,
        session_manager,
        dispatcher,
        mock_websocket,
        sample_identify_payload,
    ):
        """A dropped frame is a floor: below it INVALID_SESSION, at it complete."""
        origin = _connection(session_manager, mock_websocket)
        session = session_manager.create_session(origin, 12345, 513)
        origin.set_identified(12345, session.session_id, 513)
        for n in (1, 2):
            session_manager.record_event(
                session.session_id, {"op": 0, "t": "TEST", "s": n, "d": {}}
            )
        # Oversized: delivered live is impossible, replayable never. It is a
        # hole no resume can fill, so it must raise the floor.
        session_manager.record_event(
            session.session_id,
            {
                "op": 0,
                "t": "TEST",
                "s": 3,
                "d": "x" * (MAX_REPLAY_EVENT_BYTES + 1),
            },
        )
        for n in (4, 5):
            session_manager.record_event(
                session.session_id, {"op": 0, "t": "TEST", "s": n, "d": {}}
            )
        assert session.replay_floor == 3
        assert [event["s"] for event in session.replay_events] == [1, 2, 4, 5]

        resumer = _connection(session_manager, mock_websocket)
        payload = {
            "token": sample_identify_payload["token"],
            "session_id": session.session_id,
            "seq": 2,
        }
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer, GatewayOpcode.RESUME, payload
        )
        assert response_op == GatewayOpcode.INVALID_SESSION
        assert response_data == {"d": False}
        assert close_code is None
        assert resumer.is_authenticated is False
        assert session_manager.get_session(session.session_id) is session

        # A cursor at the floor already has the hole behind it: resume and
        # replay the surviving frames in order.
        response_op, response_data, close_code = await opcode_handler.handle(
            resumer, GatewayOpcode.RESUME, {**payload, "seq": 3}
        )
        assert response_op == GatewayOpcode.DISPATCH
        assert response_data["t"] == "RESUMED"
        assert close_code is None

        mock_websocket.send_json.reset_mock()
        assert await dispatcher.replay_events(resumer, 3) == 2
        sent = [call.args[0] for call in mock_websocket.send_json.call_args_list]
        assert [frame["s"] for frame in sent] == [4, 5]


# === Ephemeral (presence / typing) replay ==================================


class TestEphemeralReplayExpiry:
    @pytest.mark.asyncio
    async def test_presence_replay_dropped_after_privileged_intent_stripped(
        self, session_manager, mock_websocket, dispatcher
    ):
        """A presence frame under a stripped intent is expired, not replayed."""
        old = _connection(session_manager, mock_websocket)
        session = session_manager.create_session(
            old, USER, int(GatewayIntent.all_intents())
        )
        session_manager.record_event(
            session.session_id,
            {"op": 0, "t": "PRESENCE_UPDATE", "s": 1, "d": {"user_id": "7"}},
        )
        session_manager.record_event(
            session.session_id,
            {
                "op": 0,
                "t": "MESSAGE_CREATE",
                "s": 2,
                "d": {"channel_id": "8", "server_id": "7"},
            },
        )

        resumed = _connection(session_manager, mock_websocket)
        assert (
            session_manager.resume_session(resumed, session.session_id, 0) is not None
        )
        assert not resumed.intents & int(GatewayIntent.GUILD_PRESENCES)

        mock_websocket.send_json.reset_mock()
        assert await dispatcher.replay_events(resumed, 0) == 1
        sent = [
            call.args[0].get("t") for call in mock_websocket.send_json.call_args_list
        ]
        assert sent == ["MESSAGE_CREATE"]

    @pytest.mark.asyncio
    async def test_typing_replay_dropped_after_channel_access_lost(
        self, session_manager, mock_websocket, dispatcher
    ):
        """A buffered TYPING_START expires with the viewer's channel access."""
        old = _connection(session_manager, mock_websocket)
        session = session_manager.create_session(
            old,
            USER,
            int(GatewayIntent.GUILD_MESSAGES | GatewayIntent.GUILD_MESSAGE_TYPING),
        )
        await dispatcher.dispatch_event(
            Event(
                event_type=EventType.TYPING_START,
                data={"channel_id": "8", "user_id": "9", "username": "someone"},
                server_id=7,
                channel_id=8,
            ),
            [USER],
        )
        assert [event.get("t") for event in session.replay_events] == ["TYPING_START"]

        servers = Mock()
        servers.get_channel = Mock(return_value=None)
        resumed = _connection(session_manager, mock_websocket)
        with patch("src.api.get_servers", return_value=servers):
            assert (
                session_manager.resume_session(resumed, session.session_id, 0)
                is not None
            )
            mock_websocket.send_json.reset_mock()
            assert await dispatcher.replay_events(resumed, 0) == 0
        assert mock_websocket.send_json.call_args_list == []

    @pytest.mark.asyncio
    async def test_typing_replay_kept_while_channel_access_retained(
        self, session_manager, mock_websocket, dispatcher
    ):
        """Non-vacuity: the same frame still replays for a current viewer.

        The guild scope lives only in the routing fields, not in ``d``, so the
        replay intent gate must read the stamped scope instead of classifying
        this frame as a DM one -- otherwise a client holding exactly
        ``GUILD_MESSAGE_TYPING`` never sees its own missed typing frame.
        """
        old = _connection(session_manager, mock_websocket)
        session = session_manager.create_session(
            old,
            USER,
            int(GatewayIntent.GUILD_MESSAGES | GatewayIntent.GUILD_MESSAGE_TYPING),
        )
        await dispatcher.dispatch_event(
            Event(
                event_type=EventType.TYPING_START,
                data={"channel_id": "8", "user_id": "9", "username": "someone"},
                server_id=7,
                channel_id=8,
            ),
            [USER],
        )

        servers = Mock()
        servers.get_channel = Mock(return_value=SimpleNamespace(id=8))
        resumed = _connection(session_manager, mock_websocket)
        with patch("src.api.get_servers", return_value=servers):
            assert (
                session_manager.resume_session(resumed, session.session_id, 0)
                is not None
            )
            mock_websocket.send_json.reset_mock()
            assert await dispatcher.replay_events(resumed, 0) == 1
        sent = [
            call.args[0].get("t") for call in mock_websocket.send_json.call_args_list
        ]
        assert sent == ["TYPING_START"]

    @pytest.mark.asyncio
    async def test_guild_typing_replay_withheld_from_dm_typing_only_client(
        self, session_manager, mock_websocket, dispatcher
    ):
        """A guild typing frame must not replay to a DM-typing-only client."""
        old = _connection(session_manager, mock_websocket)
        session = session_manager.create_session(
            old,
            USER,
            int(GatewayIntent.DIRECT_MESSAGES | GatewayIntent.DIRECT_MESSAGE_TYPING),
        )
        await dispatcher.dispatch_event(
            Event(
                event_type=EventType.TYPING_START,
                data={"channel_id": "8", "user_id": "9", "username": "someone"},
                server_id=7,
                channel_id=8,
            ),
            [USER],
        )

        servers = Mock()
        servers.get_channel = Mock(return_value=SimpleNamespace(id=8))
        resumed = _connection(session_manager, mock_websocket)
        with patch("src.api.get_servers", return_value=servers):
            assert (
                session_manager.resume_session(resumed, session.session_id, 0)
                is not None
            )
            mock_websocket.send_json.reset_mock()
            assert await dispatcher.replay_events(resumed, 0) == 0
        assert mock_websocket.send_json.call_args_list == []


# === RESUME throttle =======================================================


class TestResumeThrottle:
    def test_resume_budget_is_five_per_ten_seconds(self):
        assert INBOUND_RATE_LIMITS[int(GatewayOpcode.RESUME)] == (5, 10.0)

    @pytest.mark.asyncio
    async def test_resume_throttle_drops_without_closing_and_refills(self, monkeypatch):
        """Exactly 5 RESUME frames per 10 s reach the handler; no close on drop."""
        clock = {"now": 0.0}
        monkeypatch.setattr(
            handlers_mod, "time", SimpleNamespace(monotonic=lambda: clock["now"])
        )
        handler = OpcodeHandler(session_manager=SessionManager())
        resume = AsyncMock(return_value=(None, None, None))
        monkeypatch.setattr(handler._connection_handler, "handle_resume", resume)
        conn = SimpleNamespace(
            connection_id="resume-throttle",
            _inbound_rate_buckets={},
            is_authenticated=False,
            is_selftest=False,
            user_id=None,
        )
        frame = {"token": "wst.1.abcdef", "session_id": SID, "seq": 0}

        outcomes = [
            await handler.handle(conn, int(GatewayOpcode.RESUME), frame)
            for _ in range(7)
        ]
        assert resume.await_count == 5
        # Over-budget frames are dropped, never turned into a close.
        assert all(close_code is None for _op, _data, close_code in outcomes)

        clock["now"] = 9.9
        await handler.handle(conn, int(GatewayOpcode.RESUME), frame)
        assert resume.await_count == 5

        clock["now"] = 10.1
        await handler.handle(conn, int(GatewayOpcode.RESUME), frame)
        assert resume.await_count == 6
