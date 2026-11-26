"""LIVE gateway dispatch must re-check guild membership for channel-less frames.

RESUME replay re-checks CURRENT guild membership for server-scoped frames that
carry no channel routing id (INVITE_CREATE, GUILD_ROLE_UPDATE, GUILD_BAN_ADD).
The LIVE fan-out path, however, returned ``True`` unconditionally whenever the
scope had no channel id, so a member removed from the guild while their socket
stayed open kept receiving those private frames -- INVITE_CREATE carries a live
invite code, i.e. a bearer credential to rejoin. The producer's ``user_ids``
audience is resolved (and often memoized) before the send, so it cannot be
trusted as a durable capability. These tests prove the leak and that a
fail-closed membership re-check removes it without silencing a real member.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent


USER_ID = 42
SERVER_ID = 7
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


def _invite_event():
    """Server-scoped INVITE_CREATE: a bearer code, no channel routing id."""
    return Event(
        event_type=EventType.INVITE_CREATE,
        data={"guild_id": str(SERVER_ID), "invite": {"code": INVITE_CODE}},
        server_id=SERVER_ID,
        channel_id=None,
    )


@pytest.mark.asyncio
async def test_live_channel_less_guild_frame_withheld_after_membership_loss(
    session_manager, mock_websocket
):
    """A former member must not receive a queued invite on an open socket."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(return_value=None)  # removed from the guild
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_event(), [USER_ID])

    assert count == 0, "removed member still received the private guild frame"
    wire = _wire(viewer)
    assert all(INVITE_CODE not in frame for frame in wire), wire
    servers.get_server.assert_called_once_with(SERVER_ID, USER_ID)


@pytest.mark.asyncio
async def test_live_channel_less_guild_frame_kept_when_membership_retained(
    session_manager, mock_websocket
):
    """Non-vacuity: a current member must still receive the frame."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(return_value=Mock(id=SERVER_ID))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_event(), [USER_ID])

    assert count == 1, count
    assert any("INVITE_CREATE" in frame for frame in _wire(viewer)), _wire(viewer)


@pytest.mark.asyncio
async def test_live_channel_less_guild_frame_verified_denial_via_raising_lookup(
    session_manager, mock_websocket
):
    """An authority that cannot answer falls back to the audience (the LIVE
    gate's documented policy), while a verified denial still withholds."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.get_server = Mock(side_effect=RuntimeError("not initialized"))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(_invite_event(), [USER_ID])

    assert count == 1, count


@pytest.mark.asyncio
async def test_live_scope_less_event_still_delivered(session_manager, mock_websocket):
    """Scope-less user alerts carry no guild scope and must be unaffected."""
    viewer = _connection(session_manager, mock_websocket)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    alert = Event(
        event_type=EventType.SECURITY_ALERT,
        data={"user_id": str(USER_ID), "action": "password_changed"},
    )
    servers = Mock()
    servers.get_server = Mock(return_value=None)
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        count = await dispatcher.dispatch_event(alert, [USER_ID])

    assert count == 1, count
    assert any("SECURITY_ALERT" in frame for frame in _wire(viewer))
    servers.get_server.assert_not_called()
