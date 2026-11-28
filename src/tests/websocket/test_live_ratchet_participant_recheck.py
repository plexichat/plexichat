"""LIVE RATCHET_UPDATE fan-out must re-check conversation participation.

``broadcast_ratchet_update`` is a live, already-open-socket fan-out carrying
private conversation metadata (conversation id, message anchor, timing). Its
participant audience is resolved once at the top of the method, and every
other private live fan-out re-checks each recipient's CURRENT access at the
final choke point (``_live_dispatch_authorized``). This path sent straight to
each socket with no such gate, so a participant removed after the audience was
resolved still received the frame on an open socket -- asymmetric with RESUME
replay, which re-checks the same ``(None, conversation_id)`` scope. These tests
prove the leak and that the choke-point re-check closes it without silencing
a viewer who is still a participant.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.dispatcher import clear_live_dispatch_channel_exists_cache
from src.api.websocket.session import SessionManager

pytestmark = pytest.mark.unit

CONVERSATION = 777
STAYER = 111
KICKED = 222


def _conn(user_id, connection_id):
    conn = MagicMock()
    conn.is_authenticated = True
    conn.connection_id = connection_id
    conn.session_id = "s-" + connection_id
    conn.intents = 0
    conn.user_id = user_id
    conn.send_json = AsyncMock(return_value=True)
    return conn


def _sent(conn):
    return [str(c.args[0]) for c in conn.send_json.call_args_list]


def _setup():
    session_manager = MagicMock(spec=SessionManager)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    clear_live_dispatch_channel_exists_cache()
    return session_manager, dispatcher


def _dm_authority(stayer_id):
    servers = Mock()
    servers.channel_exists = Mock(return_value=False)  # DM, not a server channel
    servers.get_channel = Mock(return_value=None)
    messaging = Mock()
    messaging.is_participant = Mock(side_effect=lambda cid, uid: uid == stayer_id)
    return servers, messaging


@pytest.mark.asyncio
async def test_live_ratchet_frame_withheld_after_participant_removed():
    """Pre-fix both receive (sent == 2); the removed participant must not."""
    session_manager, dispatcher = _setup()
    stayer = _conn(STAYER, "c1")
    kicked = _conn(KICKED, "c2")
    session_manager.get_connections_for_users.return_value = [stayer, kicked]
    servers, messaging = _dm_authority(STAYER)

    with (
        patch("src.core.messaging.get_participant_ids", return_value=[STAYER, KICKED]),
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=messaging),
    ):
        sent = await dispatcher.broadcast_ratchet_update(
            CONVERSATION, {"reason": "rotation", "new_interval_id": 99}
        )

    assert sent == 1, "removed participant still received the frame: %r" % (
        _sent(kicked),
    )
    assert not any("RATCHET_UPDATE" in f for f in _sent(kicked)), _sent(kicked)
    assert any("RATCHET_UPDATE" in f for f in _sent(stayer)), _sent(stayer)
    messaging.is_participant.assert_any_call(CONVERSATION, KICKED)


@pytest.mark.asyncio
async def test_live_ratchet_frame_kept_for_current_participants():
    """Non-vacuity: viewers who are still participants keep receiving it."""
    session_manager, dispatcher = _setup()
    stayer = _conn(STAYER, "c1")
    kicked = _conn(KICKED, "c2")
    session_manager.get_connections_for_users.return_value = [stayer, kicked]
    servers, messaging = _dm_authority(STAYER)
    messaging.is_participant = Mock(return_value=True)

    with (
        patch("src.core.messaging.get_participant_ids", return_value=[STAYER, KICKED]),
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=messaging),
    ):
        sent = await dispatcher.broadcast_ratchet_update(
            CONVERSATION, {"reason": "rotation"}
        )

    assert sent == 2, (sent, _sent(stayer), _sent(kicked))
    assert any("RATCHET_UPDATE" in f for f in _sent(stayer)), _sent(stayer)
    assert any("RATCHET_UPDATE" in f for f in _sent(kicked)), _sent(kicked)
