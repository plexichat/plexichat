"""LIVE invite delivery must re-check the invite permission at the socket send.

``INVITE_CREATE`` and ``INVITE_DELETE`` carry a live invite code -- a bearer
credential that lets anyone holding it join the server. The emitters scope the
audience to the inviter plus members holding ``invites.create`` /
``invites.manage`` (``_invite_event_recipients`` / ``_invite_delete_recipients``).
That audience is a SNAPSHOT resolved before the event is queued for delivery.
The dispatcher's LIVE gate re-checks only CURRENT GUILD MEMBERSHIP for a
channel-less guild frame (``test_live_dispatch_server_scope_recheck``), so a
member who stays in the guild but has their invite grant revoked while the
frame is in flight still receives the code on an open socket. These tests pin
the live permission re-check at the final delivery boundary.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent


USER_ID = 42
SERVER_ID = 7
CHANNEL_ID = 99
INVITE_CODE = "revoked-invite-code"


def _connection(session_manager, mock_websocket):
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session_manager.create_session(
        conn, USER_ID, int(GatewayIntent.GUILDS | GatewayIntent.GUILD_INVITES)
    )
    return conn


def _wire(connection):
    return [str(c.args[0]) for c in connection.websocket.send_json.call_args_list]


def _invite_create_event():
    return Event(
        event_type=EventType.INVITE_CREATE,
        data={
            "guild_id": str(SERVER_ID),
            "invite": {"code": INVITE_CODE, "channel_id": str(CHANNEL_ID)},
        },
        server_id=SERVER_ID,
        channel_id=None,
    )


def _invite_delete_event():
    return Event(
        event_type=EventType.INVITE_DELETE,
        data={"guild_id": str(SERVER_ID), "code": INVITE_CODE},
        server_id=SERVER_ID,
        channel_id=None,
    )


@pytest.mark.asyncio
async def test_live_invite_create_withheld_after_permission_revocation(
    session_manager, mock_websocket
):
    """A guild member whose invite grant was revoked must not get the code."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(return_value=Mock(id=SERVER_ID))  # still a member
    servers.has_permission = Mock(return_value=False)  # invite grant revoked
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_create_event(), [USER_ID])

    assert count == 0, "revoked member still received the live invite code"
    assert all(INVITE_CODE not in frame for frame in _wire(viewer)), _wire(viewer)
    assert servers.has_permission.called


@pytest.mark.asyncio
async def test_live_invite_delete_withheld_after_permission_revocation(
    session_manager, mock_websocket
):
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(return_value=Mock(id=SERVER_ID))
    servers.has_permission = Mock(return_value=False)
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_delete_event(), [USER_ID])

    assert count == 0
    assert all(INVITE_CODE not in frame for frame in _wire(viewer)), _wire(viewer)


@pytest.mark.asyncio
async def test_live_invite_frame_kept_when_permission_retained(
    session_manager, mock_websocket
):
    """Non-vacuity: a still-authorized member receives the invite frame."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(return_value=Mock(id=SERVER_ID))
    servers.has_permission = Mock(return_value=True)
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_create_event(), [USER_ID])

    assert count == 1, count
    assert any("INVITE_CREATE" in frame for frame in _wire(viewer)), _wire(viewer)


@pytest.mark.asyncio
async def test_live_invite_frame_kept_when_authority_raises(
    session_manager, mock_websocket
):
    """An authority that cannot answer keeps the LIVE fallback policy."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(return_value=Mock(id=SERVER_ID))
    servers.has_permission = Mock(side_effect=RuntimeError("not initialized"))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_create_event(), [USER_ID])

    assert count == 1, count
    assert any("INVITE_CREATE" in frame for frame in _wire(viewer)), _wire(viewer)
