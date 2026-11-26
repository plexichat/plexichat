"""A server-channel event emitted without ``Event.server_id`` must still be
live-rechecked with the authoritative ``channels.view`` gate.

Some producers (``emit_poll_update``, the reaction and read-receipt routes)
build a private Event carrying only ``channel_id``. ``_event_replay_scope``
then yields ``(None, channel_id)``, which both the LIVE and RESUME re-auth gates
classified as a DM: ``is_participant`` answers True for *every* member of the
channel's server regardless of ``channels.view``. A viewer kicked from the
channel therefore kept receiving the private frame on their open socket (and
on RESUME). The membership-agnostic ``channel_exists`` probe disambiguates the
scope before the DM arm runs.
"""

import pytest
from unittest.mock import Mock, patch
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent


VIEWER = 42
OTHER = 43
SERVER_CHANNEL = 8
DM_CHANNEL = 99


def _ws():
    ws = MagicMock()
    ws.client = SimpleNamespace(host="127.0.0.1")
    ws.headers = {"User-Agent": "TestClient/1.0"}
    ws.send_json = AsyncMock()
    ws.send_bytes = AsyncMock()
    ws.close = AsyncMock()
    return ws


def _connect(session_manager, user_id):
    conn = Connection(
        websocket=_ws(),
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session_manager.create_session(
        conn, user_id=user_id, intents=int(GatewayIntent.all_intents())
    )
    return conn


def _sent(conn):
    return [call.args[0] for call in conn.websocket.send_json.call_args_list]


def _poll_event():
    """Producer shape with a server channel id but NO Event.server_id."""
    return Event(
        event_type=EventType.POLL_UPDATE,
        data={
            "channel_id": str(SERVER_CHANNEL),
            "poll_id": "55",
            "body": "poll-secret",
        },
        server_id=None,
        channel_id=SERVER_CHANNEL,
    )


@pytest.mark.asyncio
async def test_missing_server_scope_live_dispatch_uses_channel_view_gate(
    session_manager,
):
    """A revoked viewer must not receive the frame; a retained viewer must."""
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    revoked = _connect(session_manager, VIEWER)
    allowed = _connect(session_manager, OTHER)

    servers = Mock()
    # The channel is real, so a None get_channel verdict is a genuine
    # channels.view revocation, not a missing row.
    servers.channel_exists = Mock(return_value=True)
    servers.get_channel = Mock(
        side_effect=lambda cid, uid: Mock(id=cid) if uid == OTHER else None
    )
    messaging = Mock()
    # Both users are still members of the channel's server. is_participant()
    # ignores channels.view and would vouch for BOTH without the new gate.
    messaging.is_participant = Mock(return_value=True)

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=messaging),
    ):
        sent = await dispatcher.dispatch_event(
            _poll_event(), [VIEWER, OTHER]
        )

    assert sent == 1, sent
    assert not any("poll-secret" in str(f) for f in _sent(revoked)), _sent(revoked)
    assert any("poll-secret" in str(f) for f in _sent(allowed)), _sent(allowed)
    # The authoritative view gate decided; DM participation did not.
    assert servers.get_channel.call_count >= 2, servers.get_channel.call_args_list
    messaging.is_participant.assert_not_called()


@pytest.mark.asyncio
async def test_missing_server_scope_dm_event_still_delivered(session_manager):
    """Non-vacuity: a genuine DM (no srv_channels row) keeps the DM path."""
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    viewer = _connect(session_manager, VIEWER)

    servers = Mock()
    servers.channel_exists = Mock(return_value=False)
    servers.get_channel = Mock(return_value=None)
    messaging = Mock()
    messaging.is_participant = Mock(return_value=True)

    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"channel_id": str(DM_CHANNEL), "content": "dm-secret"},
        server_id=None,
        channel_id=DM_CHANNEL,
    )
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=messaging),
    ):
        sent = await dispatcher.dispatch_event(event, [VIEWER])

    assert sent == 1, sent
    assert any("dm-secret" in str(f) for f in _sent(viewer)), _sent(viewer)
    messaging.is_participant.assert_called_once_with(DM_CHANNEL, VIEWER)


@pytest.mark.asyncio
async def test_missing_server_scope_replay_uses_channel_view_gate(session_manager):
    """RESUME replay of the same unscoped frame uses the channel-view gate."""
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    servers = Mock()
    servers.channel_exists = Mock(return_value=True)
    servers.get_channel = Mock(return_value=None)
    messaging = Mock()
    messaging.is_participant = Mock(return_value=True)

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=messaging),
    ):
        authorized = dispatcher._replay_scope_authorized(
            VIEWER, (None, SERVER_CHANNEL)
        )
    assert authorized is False, "revoked viewer still authorized for replay"
    messaging.is_participant.assert_not_called()

    servers.get_channel = Mock(return_value=Mock(id=SERVER_CHANNEL))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=messaging),
    ):
        assert dispatcher._replay_scope_authorized(
            VIEWER, (None, SERVER_CHANNEL)
        ) is True
