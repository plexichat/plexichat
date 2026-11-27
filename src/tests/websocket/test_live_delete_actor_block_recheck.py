"""MESSAGE_DELETE must stamp its deleter for the LIVE block re-check.

``_broadcast_message_delete`` filters two-way blocks when it resolves its
audience (the acting user is passed into ``_resolve_recipients``), but the
MESSAGE_DELETE tombstone payload omitted the acting user id. The dispatcher's
LIVE gate derives its actor only from ``author_id`` / ``user_id`` / ``actor_id``
inside ``d``, so a viewer who blocked the deleter (or was blocked by them)
after the audience snapshot kept receiving the delete frame on their open
socket. With the actor present, the existing per-recipient choke point
withholds the frame.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.api.routes.messages.messages_crud import broadcast
from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

CHANNEL = 333
GUILD = 222
ACTOR = 7
VIEWER = 42
MID = 99

pytestmark = pytest.mark.unit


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


async def _delete_payload(monkeypatch):
    """Capture the real producer's wire payload without a live socket."""
    import src.api.websocket as ws

    captured = {}

    class _Dispatcher:
        async def dispatch_event(self, event, user_ids):
            captured["event"] = event
            captured["user_ids"] = list(user_ids)
            return 1

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: _Dispatcher())
    monkeypatch.setattr(
        broadcast,
        "_resolve_recipients",
        lambda *args, **kwargs: ([VIEWER], GUILD),
    )
    mixin = broadcast.BroadcastMixin()
    await mixin._broadcast_message_delete(
        MID, CHANNEL, CHANNEL, Mock(), Mock(), SimpleNamespace(user_id=ACTOR)
    )
    # Let the create_task(broadcast_task()) body run to completion.
    await asyncio.sleep(0)
    return captured["event"].data


def _block_relation(blocked):
    rel = Mock()
    rel.is_blocked_by_either = Mock(return_value=blocked)
    return rel


def _wire_servers():
    servers = Mock()
    servers.channel_exists = Mock(return_value=True)
    servers.get_channel = Mock(return_value={"id": CHANNEL})
    return servers


async def _dispatch(data, session_manager, mock_websocket, blocked):
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    event = Event(
        event_type=EventType.MESSAGE_DELETE,
        data=data,
        server_id=GUILD,
        channel_id=CHANNEL,
    )
    with (
        patch("src.api.get_servers", return_value=_wire_servers()),
        patch("src.api.get_messaging", return_value=None),
        patch("src.api.get_relationships", return_value=_block_relation(blocked)),
        patch(
            "src.api.websocket.dispatcher._live_private_thread_members",
            return_value=None,
        ),
    ):
        return await dispatcher.dispatch_event(event, [VIEWER]), viewer


@pytest.mark.asyncio
async def test_delete_payload_carries_actor_for_live_block_gate(
    session_manager, mock_websocket, monkeypatch
):
    data = await _delete_payload(monkeypatch)
    assert data.get("user_id") == str(ACTOR), (
        "MESSAGE_DELETE must carry the deleter so the LIVE gate can "
        "re-check two-way blocks at delivery"
    )
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, True)
    assert sent == 0, "viewer who blocked the deleter still received the frame"
    assert not viewer.websocket.send_json.call_args_list


@pytest.mark.asyncio
async def test_delete_frame_kept_when_not_blocked(
    session_manager, mock_websocket, monkeypatch
):
    data = await _delete_payload(monkeypatch)
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, False)
    assert sent == 1, "unblocked viewer must still receive the delete frame"
    assert viewer.websocket.send_json.call_args_list
