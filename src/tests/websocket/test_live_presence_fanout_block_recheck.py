"""PRESENCE_UPDATE is a scope-less fan-out whose snapshot audience must be
re-checked against LIVE two-way blocks at the delivery boundary.

Producers (``_get_presence_targets`` in the REST route and the router's
presence audience cache) resolve recipients from a short-TTL snapshot and
filter block relationships only at resolution time. A PRESENCE_UPDATE frame
carries no channel/conversation id, so ``GatewayDispatcher.dispatch_event``
derives a scope-less envelope and ``_live_dispatch_authorized`` returns True
for every connection: a block established after the snapshot still let a
just-blocked party receive the actor's real presence on an open socket.
This module pins a fail-closed live block re-check at the delivery boundary.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

pytestmark = pytest.mark.unit

VIEWER = 42
ACTOR = 7
MARKER = "live-presence-secret"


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


def _presence():
    return Event(
        event_type=EventType.PRESENCE_UPDATE,
        data={
            "user_id": str(ACTOR),
            "status": "online",
            "custom_status": MARKER,
            "custom_emoji": None,
        },
    )


def _sent(conn):
    return [str(c.args[0]) for c in conn.websocket.send_json.call_args_list]


@pytest.mark.asyncio
async def test_live_presence_frame_withheld_after_block(
    session_manager, mock_websocket
):
    """A just-blocked viewer must not get real presence on an open socket."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    relationships = Mock()
    relationships.get_all_blocked_ids = Mock(return_value=[VIEWER])

    with patch("src.api.get_relationships", return_value=relationships):
        count = await dispatcher.dispatch_event(_presence(), [VIEWER])

    assert count == 0, "just-blocked viewer received the private presence frame"
    assert not any(MARKER in f for f in _sent(viewer)), _sent(viewer)
    relationships.get_all_blocked_ids.assert_called_once_with(ACTOR)


@pytest.mark.asyncio
async def test_live_presence_frame_kept_when_not_blocked(
    session_manager, mock_websocket
):
    """Non-vacuity: an unblocked viewer keeps receiving presence."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    relationships = Mock()
    relationships.get_all_blocked_ids = Mock(return_value=[])

    with patch("src.api.get_relationships", return_value=relationships):
        count = await dispatcher.dispatch_event(_presence(), [VIEWER])

    assert count == 1, count
    assert any(MARKER in f for f in _sent(viewer)), _sent(viewer)


@pytest.mark.asyncio
async def test_live_presence_fails_closed_on_raising_block_store(
    session_manager, mock_websocket
):
    """A wired but unavailable block authority withholds the frame."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    relationships = Mock()
    relationships.get_all_blocked_ids = Mock(side_effect=RuntimeError("store down"))

    with patch("src.api.get_relationships", return_value=relationships):
        count = await dispatcher.dispatch_event(_presence(), [VIEWER])

    assert count == 0, count


@pytest.mark.asyncio
async def test_live_presence_falls_back_when_no_authority_wired(
    session_manager, mock_websocket
):
    """Deployments without the optional relationships module keep delivery."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    with patch("src.api.get_relationships", return_value=None):
        count = await dispatcher.dispatch_event(_presence(), [VIEWER])

    assert count == 1, count


@pytest.mark.asyncio
async def test_other_scope_less_events_unaffected(session_manager, mock_websocket):
    """Only PRESENCE_UPDATE is re-checked; other badge/alert frames pass."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    relationships = Mock()
    relationships.get_all_blocked_ids = Mock(return_value=[VIEWER])
    event = Event(
        event_type=EventType.NOTIFICATION_UPDATE,
        data={
            "id": "1000",
            "user_id": str(ACTOR),
            "read": True,
            "custom_status": MARKER,
        },
    )

    with patch("src.api.get_relationships", return_value=relationships):
        count = await dispatcher.dispatch_event(event, [VIEWER])

    assert count == 1, count
    relationships.get_all_blocked_ids.assert_not_called()
