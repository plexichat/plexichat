"""MESSAGE_DELETE_BULK must stamp its actor for the LIVE block re-check.

``emit_message_delete_bulk`` filters two-way blocks when it resolves the
audience and passes ``actor_id`` into the resolver, but the on-wire payload
omitted the acting user id. The dispatcher's LIVE gate derives its actor only
from ``author_id`` / ``user_id`` / ``actor_id`` inside ``d``, so a viewer who
blocked the deleter (or was blocked by them) after the audience snapshot kept
receiving the bulk-delete frame on an open socket. With the actor present, the
existing per-recipient choke point withholds the frame.
"""

from unittest.mock import Mock, patch

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.events import gateway_emit
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

CHANNEL = 333
GUILD = 222
ACTOR = 7
VIEWER = 42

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


def _bulk_payload(monkeypatch):
    """Capture the real emitter's wire payload without dispatching it."""
    captured = {}
    monkeypatch.setattr(
        gateway_emit,
        "resolve_channel_event_recipients",
        lambda *args, **kwargs: [VIEWER],
    )
    monkeypatch.setattr(
        gateway_emit,
        "_emit",
        lambda event_type, data, **kwargs: captured.update(
            event_type=event_type, data=data, kwargs=kwargs
        ),
    )
    gateway_emit.emit_message_delete_bulk(
        CHANNEL, [99], guild_id=GUILD, actor_id=ACTOR
    )
    return captured["data"]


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
        event_type=EventType.MESSAGE_DELETE_BULK,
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
async def test_bulk_delete_payload_carries_actor_for_live_block_gate(
    session_manager, mock_websocket, monkeypatch
):
    data = _bulk_payload(monkeypatch)
    assert data.get("user_id") == str(ACTOR), (
        "MESSAGE_DELETE_BULK must carry the deleter so the LIVE gate can "
        "re-check two-way blocks at delivery"
    )
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, True)
    assert sent == 0, "viewer who blocked the deleter still received the frame"
    assert not viewer.websocket.send_json.call_args_list


@pytest.mark.asyncio
async def test_bulk_delete_frame_kept_when_not_blocked(
    session_manager, mock_websocket, monkeypatch
):
    data = _bulk_payload(monkeypatch)
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, False)
    assert sent == 1, "unblocked viewer must still receive the bulk-delete frame"
    assert viewer.websocket.send_json.call_args_list
