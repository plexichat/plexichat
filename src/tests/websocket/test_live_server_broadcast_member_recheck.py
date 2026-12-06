"""LIVE server broadcast must re-check each recipient's guild membership.

``broadcast_to_server`` resolves the guild's member ids once and then sends
to the resulting open sockets. That audience is a routing snapshot: a member
removed from the guild between the lookup and the send still received a
private server-scoped frame. Every other private LIVE fan-out re-checks each
recipient at the choke point (``GatewayDispatcher._live_dispatch_authorized``);
this one did not. The regression below proves the leak (a removed member
receives the frame pre-fix) and that the per-recipient fail-closed re-check
removes it without silencing a member who is still in the guild. An authority
that cannot be consulted keeps the established LIVE fallback policy.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

pytestmark = pytest.mark.unit

SERVER = 7
STAYED = 111
REMOVED = 222
MARKER = "private-server-broadcast-marker"


def _connect(session_manager, user_id):
    websocket = MagicMock()
    websocket.client = MagicMock(host="127.0.0.1")
    websocket.headers = {"User-Agent": "TestClient/1.0"}
    websocket.send_json = AsyncMock(return_value=True)
    websocket.close = AsyncMock()
    conn = Connection(
        websocket=websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session_manager.create_session(
        conn, user_id=user_id, intents=int(GatewayIntent.all_intents())
    )
    return conn


def _event():
    return Event(
        event_type=EventType.GUILD_MEMBER_ADD,
        data={"guild_id": str(SERVER), "user": {"id": "999"}, "note": MARKER},
        server_id=SERVER,
    )


@pytest.mark.asyncio
async def test_removed_guild_member_does_not_receive_live_broadcast(
    session_manager,
):
    """A member removed after the audience snapshot must not get the frame."""
    stayed = _connect(session_manager, STAYED)
    removed = _connect(session_manager, REMOVED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    # Audience source hands back a stale member list (both users).
    roster = Mock()
    roster.get_member_user_ids = Mock(return_value=[STAYED, REMOVED])
    # Authoritative current membership says only STAYED is still a member.
    api_servers = Mock()
    api_servers.get_server = Mock(side_effect=lambda sid, uid: uid == STAYED)

    with (
        patch("src.api.websocket.get_servers_module", return_value=roster),
        patch("src.api.get_servers", return_value=api_servers),
    ):
        count = await dispatcher.broadcast_to_server(SERVER, _event())

    assert count == 1, (
        "a member removed from the guild after the audience snapshot still "
        "received the private server-scoped frame"
    )
    stayed.websocket.send_json.assert_called_once()
    removed.websocket.send_json.assert_not_called()
    api_servers.get_server.assert_any_call(SERVER, STAYED)
    api_servers.get_server.assert_any_call(SERVER, REMOVED)


@pytest.mark.asyncio
async def test_current_guild_members_still_receive_live_broadcast(session_manager):
    """Positive control: only a verified removal withholds the frame."""
    stayed = _connect(session_manager, STAYED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    roster = Mock()
    roster.get_member_user_ids = Mock(return_value=[STAYED])
    api_servers = Mock()
    api_servers.get_server = Mock(return_value=True)

    with (
        patch("src.api.websocket.get_servers_module", return_value=roster),
        patch("src.api.get_servers", return_value=api_servers),
    ):
        count = await dispatcher.broadcast_to_server(SERVER, _event())

    assert count == 1
    stayed.websocket.send_json.assert_called_once()
