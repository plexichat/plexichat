"""RESUME replay must re-check SERVER membership for channel-less guild frames.

A gateway session outlives its socket. Server-scoped DISPATCH frames that carry
no channel routing id -- INVITE_CREATE, GUILD_ROLE_UPDATE, GUILD_BAN_ADD, ... --
are private to that guild. INVITE_CREATE in particular carries a live invite
code, i.e. a bearer credential to rejoin the guild. ``_event_replay_scope``
used to return None whenever a frame had no channel id, so no scope marker was
stamped and RESUME replayed the frame unconditionally -- even to a viewer whose
guild membership was revoked while the socket was gone. Channel-scoped frames
already get a current-membership re-check; server-scoped frames were the
missing half.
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
    return conn


def _sent_types(connection):
    return [
        call.args[0].get("t") for call in connection.websocket.send_json.call_args_list
    ]


def _invite_event():
    """A server-scoped INVITE_CREATE: bearer code, no channel routing id."""
    return Event(
        event_type=EventType.INVITE_CREATE,
        data={
            "guild_id": str(SERVER_ID),
            "invite": {"code": INVITE_CODE, "inviter_id": "7"},
        },
        server_id=SERVER_ID,
        channel_id=None,
    )


@pytest.mark.asyncio
async def test_resume_replay_withholds_server_event_after_membership_loss(
    session_manager, mock_websocket
):
    """A queued server frame must not replay after the viewer left the guild."""
    intents = int(GatewayIntent.GUILDS | GatewayIntent.GUILD_INVITES)
    old = _connection(session_manager, mock_websocket)
    session = session_manager.create_session(old, USER_ID, intents)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    # The viewer can see the invite when it is created; the frame is recorded
    # into the session replay buffer by the normal dispatch path.
    await dispatcher.dispatch_event(_invite_event(), [USER_ID])
    recorded = session_manager.get_replay_events(session.session_id, 0)
    assert any(e.get("t") == "INVITE_CREATE" for e in recorded), recorded

    # While disconnected the viewer is removed from the guild.
    servers = Mock()
    servers.get_server = Mock(return_value=None)
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        resumed = _connection(session_manager, mock_websocket)
        assert (
            session_manager.resume_session(resumed, session.session_id, 0) is not None
        )
        resumed.websocket.send_json.reset_mock()
        await dispatcher.replay_events(resumed, 0)

    assert "INVITE_CREATE" not in _sent_types(resumed)
    wire = [str(call.args[0]) for call in resumed.websocket.send_json.call_args_list]
    assert all(INVITE_CODE not in frame for frame in wire)


@pytest.mark.asyncio
async def test_resume_replay_keeps_server_event_when_membership_retained(
    session_manager, mock_websocket
):
    """Non-vacuity: a still-authorised member keeps receiving the frame."""
    intents = int(GatewayIntent.GUILDS | GatewayIntent.GUILD_INVITES)
    old = _connection(session_manager, mock_websocket)
    session = session_manager.create_session(old, USER_ID, intents)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    await dispatcher.dispatch_event(_invite_event(), [USER_ID])

    servers = Mock()
    servers.get_server = Mock(return_value=Mock(id=SERVER_ID))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        resumed = _connection(session_manager, mock_websocket)
        assert (
            session_manager.resume_session(resumed, session.session_id, 0) is not None
        )
        resumed.websocket.send_json.reset_mock()
        await dispatcher.replay_events(resumed, 0)

    assert "INVITE_CREATE" in _sent_types(resumed)
