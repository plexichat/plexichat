"""ARTIFACT_* lifecycle frames must stamp their author for the LIVE block gate.

``ArtifactManager._emit_lifecycle_event`` fans a private artifact title out to
the conversation's participant snapshot, but the wire payload omitted the
author id. The dispatcher's LIVE choke point derives its actor solely from
``author_id`` / ``user_id`` / ``actor_id`` inside ``d``, so its verified
two-way-block re-check was inert: a viewer who blocked the author (or was
blocked by them) after the audience snapshot still received the private artifact
frame on an open socket. Stamping the author makes the existing per-recipient
choke point withhold the frame; unblocked viewers are unaffected.
"""

from unittest.mock import Mock, patch

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.core.artifacts.manager import ArtifactManager
from src.core.artifacts.models import Artifact, ArtifactStatus, ArtifactType
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

CHANNEL = 333
GUILD = 222
AUTHOR = 7
VIEWER = 42
ART_ID = 5150

pytestmark = pytest.mark.unit


def _artifact():
    return Artifact(
        id=ART_ID,
        conversation_id=ART_ID,
        channel_id=CHANNEL,
        server_id=GUILD,
        author_id=AUTHOR,
        artifact_type=ArtifactType.UPLOAD,
        title="private artifact title",
        summary=None,
        status=ArtifactStatus.COMPLETED,
        recorded=False,
        has_transcript=False,
        payload={},
        created_at=1,
        updated_at=1,
    )


def _producer_data(monkeypatch):
    """Capture the real artifact lifecycle wire payload without a live socket."""
    import src.core.events as events

    captured = {}

    def _capture(event, **kwargs):
        captured["event"] = event
        captured["kwargs"] = kwargs
        return 1

    monkeypatch.setattr(events, "is_setup", lambda: True)
    monkeypatch.setattr(events, "dispatch", _capture)
    manager = object.__new__(ArtifactManager)
    manager._emit_lifecycle_event("create", _artifact(), user_ids=[VIEWER])
    return captured["event"].data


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
        event_type=EventType.ARTIFACT_CREATE,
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
async def test_artifact_frame_carries_author_for_live_block_gate(
    session_manager, mock_websocket, monkeypatch
):
    data = _producer_data(monkeypatch)
    assert data.get("user_id") == str(AUTHOR), (
        "ARTIFACT_* must carry the author so the LIVE gate can re-check "
        "two-way blocks at delivery"
    )
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, True)
    assert sent == 0, "viewer who blocked the author still received the frame"
    assert not viewer.websocket.send_json.call_args_list


@pytest.mark.asyncio
async def test_blocked_viewer_is_withheld_by_live_gate(
    session_manager, mock_websocket, monkeypatch
):
    """Direct delivery proof: the block re-check must not be inert."""
    data = _producer_data(monkeypatch)
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, True)
    assert sent == 0, "blocked viewer received the private artifact frame"
    assert not viewer.websocket.send_json.call_args_list


@pytest.mark.asyncio
async def test_artifact_frame_kept_when_not_blocked(
    session_manager, mock_websocket, monkeypatch
):
    data = _producer_data(monkeypatch)
    sent, viewer = await _dispatch(data, session_manager, mock_websocket, False)
    assert sent == 1, "unblocked viewer must still receive the artifact frame"
    assert viewer.websocket.send_json.call_args_list
