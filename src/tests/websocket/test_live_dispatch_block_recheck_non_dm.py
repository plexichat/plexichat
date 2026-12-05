"""LIVE non-DM dispatch must re-check two-way blocks at the send choke point.

Server-channel typing audiences (``_exclude_blocked_recipients``) and presence
targets (``_get_presence_targets``) filter two-way blocks at emit time.
``_live_dispatch_authorized`` re-checks current channel/guild access at the
final LIVE choke point, but its block arm lived only in the DM branch -- below
the early returns for scope-less frames and for server-scoped frames. A block
established after the audience was resolved therefore let a just-blocked party
keep receiving the actor's typing / presence frame on an already-open socket.
These tests prove the leak and that hoisting the verified-block re-check to the
top of the choke point removes it without silencing an unblocked viewer.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

VIEWER = 42
ACTOR = 7
SERVER = 99
CHANNEL = 321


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


def _relationships(blocked):
    rel = Mock()
    rel.is_blocked_by_either = Mock(return_value=blocked)
    return rel


def _typing_event():
    return Event(
        event_type=EventType.TYPING_START,
        data={
            "channel_id": str(CHANNEL),
            "user_id": str(ACTOR),
            "username": "typist",
        },
        server_id=SERVER,
        channel_id=CHANNEL,
    )


def _servers_view_intact():
    servers = Mock()
    servers.channel_exists = Mock(return_value=True)
    servers.get_channel = Mock(return_value={"id": CHANNEL})
    return servers


@pytest.mark.asyncio
async def test_live_server_channel_typing_withheld_after_block(
    session_manager, mock_websocket
):
    """A viewer blocked after audience resolution must not get the typing frame.

    Pre-fix this frame IS delivered (sent == 1): the server-channel arm of the
    live gate returns on get_channel before the DM-only block arm can run.
    """
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    with (
        patch("src.api.get_servers", return_value=_servers_view_intact()),
        patch("src.api.get_messaging", return_value=None),
        patch("src.api.get_relationships", return_value=_relationships(True)),
    ):
        sent = await dispatcher.dispatch_event(_typing_event(), [VIEWER])

    assert sent == 0, "blocked viewer still received the server-channel typing frame"
    assert not _sent(viewer), _sent(viewer)


@pytest.mark.asyncio
async def test_live_presence_withheld_after_block(session_manager, mock_websocket):
    """Scope-less presence frames carry no channel scope, so the live gate's
    scope-less early return bypassed the DM-only block arm entirely."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    event = Event(
        event_type=EventType.PRESENCE_UPDATE,
        data={"user_id": str(ACTOR), "status": "online"},
    )

    with (
        patch("src.api.get_relationships", return_value=_relationships(True)),
    ):
        sent = await dispatcher.dispatch_event(event, [VIEWER])

    assert sent == 0, "blocked viewer still received the presence frame"
    assert not _sent(viewer), _sent(viewer)


@pytest.mark.asyncio
async def test_live_server_channel_typing_kept_when_not_blocked(
    session_manager, mock_websocket
):
    """Non-vacuity: intact view and no block still delivers the frame."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    with (
        patch("src.api.get_servers", return_value=_servers_view_intact()),
        patch("src.api.get_messaging", return_value=None),
        patch("src.api.get_relationships", return_value=_relationships(False)),
    ):
        sent = await dispatcher.dispatch_event(_typing_event(), [VIEWER])

    assert sent == 1, sent
    assert any("typist" in f for f in _sent(viewer)), _sent(viewer)
