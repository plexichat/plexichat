"""Regression: channel-scoped LIVE gateway frames in a private thread must
re-check CURRENT thread membership at the delivery boundary.

``emit_typing_start`` / read receipts / reactions / polls resolve a private
thread's member set once and hand it to ``dispatch`` as an explicit snapshot.
The frame carries ``(server_id, channel_id=thread_id)`` scope, but the
dispatcher's live gate re-checks ``get_channel`` -- which verifies guild
membership and ``channels.view`` only, NOT the separate ``thread_members``
table. A member removed from the private thread after the audience snapshot
but still present in the guild therefore kept receiving the private frame on
an open socket. This module pins a fail-closed per-recipient thread-membership
re-check at the final delivery choke point.
"""

import pytest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.opcodes import GatewayOpcode
from src.api.websocket.session import SessionManager
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

pytestmark = pytest.mark.unit

GUILD = 7
THREAD = 100
ACTOR = 1
STAYED = 111
REMOVED = 222


def _connect(sm, user_id):
    websocket = MagicMock()
    websocket.client = MagicMock(host="127.0.0.1")
    websocket.headers = {"User-Agent": "SEC-ZB204/1.0"}
    websocket.send_json = AsyncMock(return_value=True)
    websocket.close = AsyncMock()
    conn = Connection(
        websocket=websocket,
        connection_id=sm.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    sm.add_connection(conn)
    sm.create_session(
        conn, user_id=user_id, intents=int(GatewayIntent.all_intents())
    )
    return conn


def _authorities(*, thread_type="private", members=(STAYED,), raise_members=False):
    """Server source grants guild view to both; thread roster is authoritative."""
    servers = MagicMock()
    servers.channel_exists.return_value = True
    # Both users remain guild members with channels.view -- only the private
    # thread roster changed. This is the blind spot being closed.
    servers.get_channel.return_value = SimpleNamespace(id=THREAD, server_id=GUILD)
    servers.get_server.return_value = True

    threads = MagicMock()
    threads.is_setup.return_value = True
    threads._setup_complete = True
    threads.get_thread_type_value.return_value = thread_type
    if raise_members:
        threads.get_thread_member_user_ids.side_effect = RuntimeError(
            "thread roster store unavailable"
        )
    else:
        threads.get_thread_member_user_ids.return_value = list(members)
    return servers, threads


@pytest.fixture
def session_manager():
    return SessionManager(
        heartbeat_interval_ms=45000,
        session_timeout_ms=60000,
        max_connections_per_user=5,
    )


def _typing_event():
    return Event(
        event_type=EventType.TYPING_START,
        data={"channel_id": str(THREAD), "user_id": str(ACTOR)},
        server_id=GUILD,
        channel_id=THREAD,
    )


@pytest.mark.asyncio
async def test_removed_private_thread_member_does_not_receive_live_frame(
    session_manager,
):
    """A member removed after the audience snapshot must not get the frame."""
    stayed = _connect(session_manager, STAYED)
    removed = _connect(session_manager, REMOVED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    servers, threads = _authorities()

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_relationships", return_value=None),
        patch("src.core.threads", threads, create=True),
    ):
        count = await dispatcher.dispatch_event(_typing_event(), [STAYED, REMOVED])

    assert count == 1, (
        "removed private-thread member still received the live channel-scoped frame"
    )
    stayed.websocket.send_json.assert_called_once()
    removed.websocket.send_json.assert_not_called()


@pytest.mark.asyncio
async def test_current_private_thread_member_still_receives_live_frame(
    session_manager,
):
    """Positive control: a verified current member is not silenced."""
    stayed = _connect(session_manager, STAYED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    servers, threads = _authorities()

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_relationships", return_value=None),
        patch("src.core.threads", threads, create=True),
    ):
        count = await dispatcher.dispatch_event(_typing_event(), [STAYED])

    assert count == 1
    stayed.websocket.send_json.assert_called_once()


@pytest.mark.asyncio
async def test_private_thread_roster_failure_fails_closed(session_manager):
    """A private thread whose roster lookup raises withholds the frame."""
    stayed = _connect(session_manager, STAYED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    servers, threads = _authorities(raise_members=True)

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_relationships", return_value=None),
        patch("src.core.threads", threads, create=True),
    ):
        count = await dispatcher.dispatch_event(_typing_event(), [STAYED])

    assert count == 0
    stayed.websocket.send_json.assert_not_called()


@pytest.mark.asyncio
async def test_public_thread_or_normal_channel_unaffected(session_manager):
    """No thread dimension on a public channel: the existing gate is intact."""
    stayed = _connect(session_manager, STAYED)
    removed = _connect(session_manager, REMOVED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    servers, threads = _authorities(thread_type="public")

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_relationships", return_value=None),
        patch("src.core.threads", threads, create=True),
    ):
        count = await dispatcher.dispatch_event(_typing_event(), [STAYED, REMOVED])

    assert count == 2
    stayed.websocket.send_json.assert_called_once()
    removed.websocket.send_json.assert_called_once()


@pytest.mark.asyncio
async def test_raw_opcode_fanout_rechecks_private_thread_member(session_manager):
    """The raw opcode fan-out (voice speaking) shares the same thread gate."""
    stayed = _connect(session_manager, STAYED)
    removed = _connect(session_manager, REMOVED)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    servers, threads = _authorities()

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_relationships", return_value=None),
        patch("src.core.threads", threads, create=True),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [STAYED, REMOVED],
            GatewayOpcode.VOICE_SPEAKING,
            {
                "user_id": str(ACTOR),
                "channel_id": str(THREAD),
                "speaking": True,
                "volume": 1.0,
            },
        )

    assert count == 1
    stayed.websocket.send_json.assert_called_once()
    removed.websocket.send_json.assert_not_called()
