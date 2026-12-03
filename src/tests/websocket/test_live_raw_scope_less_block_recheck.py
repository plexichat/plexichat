"""LIVE scope-less raw fan-out must still re-check two-way blocks.

``dispatch_raw_to_users`` is a live, already-open-socket fan-out. Its
``_raw_dispatch_scope`` helper derives no scope for a frame with no channel /
conversation id, and the fan-out gated its choke-point call on
``live_scope is not None``. The verified two-way block re-check lives at the
TOP of ``_live_dispatch_authorized`` and applies to every actor-bearing frame,
including scope-less ones, so skipping the call entirely let a just-blocked
party keep receiving the actor's raw frame. These tests prove the leak and
that applying the same choke point to scope-less frames closes it while
keeping benign scope-less and still-authorized scoped frames unaffected.
"""

import pytest
from unittest.mock import Mock, patch

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.opcodes import GatewayOpcode
from src.core.events.types import GatewayIntent

VIEWER = 42
ACTOR = 7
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


@pytest.mark.asyncio
async def test_live_scope_less_raw_frame_withheld_after_block(
    session_manager, mock_websocket
):
    """A just-blocked party must not get a scope-less actor-bearing raw frame.

    Pre-fix this frame is delivered (count == 1): the fan-out gates its
    ``_live_dispatch_authorized`` call on a derived scope, so the block
    re-check at the top of the choke point never runs for a scope-less frame.
    """
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    frame = {"user_id": str(ACTOR), "status": "online"}  # no channel id -> scope None

    with (
        patch("src.api.get_servers", return_value=None),
        patch("src.api.get_messaging", return_value=None),
        patch("src.api.get_relationships", return_value=_relationships(True)),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [VIEWER], GatewayOpcode.VOICE_SPEAKING, frame
        )

    assert count == 0, "blocked viewer still received the scope-less raw frame"
    assert not _sent(viewer), _sent(viewer)


@pytest.mark.asyncio
async def test_live_scope_less_raw_frame_kept_when_not_blocked(
    session_manager, mock_websocket
):
    """Non-vacuity: a scope-less frame with no verified block still delivers."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    frame = {"user_id": str(ACTOR), "status": "online"}

    with (
        patch("src.api.get_servers", return_value=None),
        patch("src.api.get_messaging", return_value=None),
        patch("src.api.get_relationships", return_value=_relationships(False)),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [VIEWER], GatewayOpcode.VOICE_SPEAKING, frame
        )

    assert count == 1, count
    assert any("online" in f for f in _sent(viewer)), _sent(viewer)


@pytest.mark.asyncio
async def test_live_scoped_raw_frame_still_withheld_after_block(
    session_manager, mock_websocket
):
    """Regression: the existing scoped raw-fan-out block gate is unchanged."""
    viewer = _connect(session_manager, mock_websocket, VIEWER)
    dispatcher = GatewayDispatcher(session_manager=session_manager)

    servers = Mock()
    servers.channel_exists = Mock(return_value=True)
    servers.get_channel = Mock(return_value={"id": CHANNEL})
    frame = {"user_id": str(ACTOR), "channel_id": str(CHANNEL), "speaking": True}

    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
        patch("src.api.get_relationships", return_value=_relationships(True)),
    ):
        count = await dispatcher.dispatch_raw_to_users(
            [VIEWER], GatewayOpcode.VOICE_SPEAKING, frame
        )

    assert count == 0, "blocked viewer still received the scoped raw frame"
    assert not _sent(viewer), _sent(viewer)
