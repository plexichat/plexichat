"""LIVE gateway DM dispatch must re-check two-way blocks at the send choke point.

The router (``EventRouter._resolve_dm_participant_ids``) and every private
channel emitter (``resolve_channel_event_recipients``) filter two-way block
relationships BEFORE handing a DM audience to the dispatcher. That audience is
a routing hint resolved (and often memoized) before the send: a block created
after resolution still left a just-blocked party receiving the actor's private
DM frame on their already-open socket. ``_live_dispatch_authorized`` re-checks
current participation and channel view at the final LIVE choke point but had
no block arm, so it granted the frame. These tests prove the leak and that a
fail-closed two-way block re-check removes it without silencing an unblocked
participant.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent


VIEWER = 42
ACTOR = 7
DM_ID = 99


def _connect(session_manager, mock_websocket, user_id):
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session_manager.create_session(
        conn, user_id=user_id, intents=int(GatewayIntent.all_intents())
    )
    return conn


def _dm_message(content):
    """DM producer that puts the conversation id only in ``d`` (alias case)."""
    return Event(
        event_type=EventType.MESSAGE_CREATE,
        data={
            "id": "501",
            "channel_id": str(DM_ID),
            "conversation_id": str(DM_ID),
            "author_id": str(ACTOR),
            "content": content,
        },
    )


def _sent(conn):
    return [str(c.args[0]) for c in conn.websocket.send_json.call_args_list]


@pytest.mark.asyncio
async def test_live_dm_frame_withheld_after_block(session_manager, mock_websocket):
    """A just-blocked participant must not receive the actor's private DM frame.

    Pre-fix this frame IS delivered (count == 1) because the LIVE gate sees a
    still-valid participation verdict and has no block arm.
    """
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    messaging = Mock()
    messaging.is_participant = Mock(return_value=True)  # still a participant
    relationships = Mock()
    relationships.is_blocked_by_either = Mock(return_value=True)  # blocked since

    with (
        patch("src.api.get_servers", return_value=None),
        patch("src.api.get_messaging", return_value=messaging),
        patch("src.api.get_relationships", return_value=relationships),
    ):
        count = await dispatcher.dispatch_event(_dm_message("dm secret"), [VIEWER])

    assert count == 0, "blocked DM participant still received the private frame"
    assert not any("dm secret" in f for f in _sent(viewer)), _sent(viewer)
    relationships.is_blocked_by_either.assert_called_once_with(VIEWER, ACTOR)


@pytest.mark.asyncio
async def test_live_dm_frame_kept_when_not_blocked(session_manager, mock_websocket):
    """Non-vacuity: an unblocked participant keeps receiving the frame."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    messaging = Mock()
    messaging.is_participant = Mock(return_value=True)
    relationships = Mock()
    relationships.is_blocked_by_either = Mock(return_value=False)

    with (
        patch("src.api.get_servers", return_value=None),
        patch("src.api.get_messaging", return_value=messaging),
        patch("src.api.get_relationships", return_value=relationships),
    ):
        count = await dispatcher.dispatch_event(_dm_message("still visible"), [VIEWER])

    assert count == 1, count
    assert any("still visible" in f for f in _sent(viewer)), _sent(viewer)


@pytest.mark.asyncio
async def test_live_dm_block_fallback_when_authority_unavailable(
    session_manager, mock_websocket
):
    """No relationship source wired -> the LIVE gate's documented fallback."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    messaging = Mock()
    messaging.is_participant = Mock(return_value=True)
    with (
        patch("src.api.get_servers", return_value=None),
        patch("src.api.get_messaging", return_value=messaging),
        patch("src.api.get_relationships", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_dm_message("fallback"), [VIEWER])
    assert count == 1, count
