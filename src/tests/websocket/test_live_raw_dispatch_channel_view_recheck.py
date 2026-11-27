"""LIVE raw-opcode fan-out must re-check channel access at the send choke point.

``dispatch_raw_to_users`` is the live fan-out for peer-visible voice opcodes
(VOICE_SPEAKING and the server-initiated VOICE_SDP_OFFER). Its audience is
resolved at emit time -- ``_get_typing_recipient_ids`` walks the channel's
viewers and filters two-way blocks -- and the speaking hot path memoizes that
audience once per frame. Every other live dispatch path re-checks the viewer's
CURRENT access at the final choke point (``_live_dispatch_authorized``), but
the raw opcode fan-out did not: a member who lost ``channels.view`` between
audience resolution and the send still received the frame on their
already-open socket. These tests prove the leak and that the fail-closed
re-check removes it without silencing a viewer who still has access.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import (
    GatewayDispatcher,
    clear_live_dispatch_channel_exists_cache,
)
from src.api.websocket.opcodes import GatewayOpcode
from src.core.events.types import GatewayIntent

VIEWER = 42
ACTOR = 7
VOICE_CHANNEL = 321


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


def _sent(conn):
    return [str(c.args[0]) for c in conn.websocket.send_json.call_args_list]


def _speaking_payload():
    return {
        "user_id": str(ACTOR),
        "channel_id": str(VOICE_CHANNEL),
        "speaking": True,
        "volume": 0.5,
    }


@pytest.mark.asyncio
async def test_live_raw_voice_frame_withheld_after_channel_view_loss(
    session_manager, mock_websocket
):
    """A viewer who lost channel view must not get the voice speaking frame.

    Pre-fix this frame IS delivered (count == 1): the raw opcode fan-out has
    no choke-point re-check at all.
    """
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    clear_live_dispatch_channel_exists_cache()

    servers = Mock()
    servers.channel_exists = Mock(return_value=True)  # channel is still real
    servers.get_channel = Mock(return_value=None)  # viewer lost channels.view

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [VIEWER], GatewayOpcode.VOICE_SPEAKING, _speaking_payload()
        )

    assert count == 0, "viewer who lost channel view still received the frame"
    assert not any(str(VOICE_CHANNEL) in f for f in _sent(viewer)), _sent(viewer)
    servers.get_channel.assert_called_once_with(VOICE_CHANNEL, VIEWER)


@pytest.mark.asyncio
async def test_live_raw_voice_frame_kept_when_view_intact(
    session_manager, mock_websocket
):
    """Non-vacuity: a viewer who can still see the channel keeps receiving it."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    clear_live_dispatch_channel_exists_cache()

    servers = Mock()
    servers.channel_exists = Mock(return_value=True)
    servers.get_channel = Mock(return_value={"id": VOICE_CHANNEL})

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [VIEWER], GatewayOpcode.VOICE_SPEAKING, _speaking_payload()
        )

    assert count == 1, count
    assert any("speaking" in f for f in _sent(viewer)), _sent(viewer)


@pytest.mark.asyncio
async def test_live_raw_scope_less_frame_unaffected(session_manager, mock_websocket):
    """Frames with no channel/conversation id keep their existing behaviour."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    with (
        patch("src.api.get_servers", return_value=None),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [VIEWER], GatewayOpcode.VOICE_SPEAKING, {"speaking": True}
        )

    assert count == 1, count
