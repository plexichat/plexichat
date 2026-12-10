"""RESUME replay must re-check each distinct scope once, not once per frame.

``GatewayDispatcher.replay_events`` re-authorizes every buffered frame
against the resuming principal's CURRENT scope access. A reconnect burst
routinely buffers many frames for the same channel (up to
``max_replay_events``), and the unmemoized loop re-ran the authoritative
``get_channel`` lookup for every single frame -- up to 100 identical DB
round trips to deliver one replay.

The verdict for one principal and one coerced ``(server_id, channel_id)``
scope is invariant within a single replay call, so it is memoized for the
duration of that call only: distinct scopes still cost one authoritative
check each, denials stay withheld (and are cached fail-closed), and the
next RESUME re-checks against fresh membership. The observable counter is
the number of ``get_channel`` calls.
"""

from unittest.mock import Mock, patch

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.session import REPLAY_SCOPE_KEY
from src.core.events.types import GatewayIntent


USER_ID = 42
SERVER_ID = 7
CHANNEL_ID = 8
OTHER_CHANNEL_ID = 9
INTENTS = int(GatewayIntent.GUILD_MESSAGES | GatewayIntent.DIRECT_MESSAGES)


def _connection(session_manager, mock_websocket):
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    return conn


def _record(session_manager, session_id, *, channel_id, count, start_seq=1):
    for offset in range(count):
        session_manager.record_event(
            session_id,
            {
                "op": 0,
                "t": "MESSAGE_CREATE",
                "s": start_seq + offset,
                "d": {
                    "id": str(500 + start_seq + offset),
                    "server_id": str(SERVER_ID),
                    "channel_id": str(channel_id),
                    "content": f"burst-{channel_id}-{offset}",
                },
            },
            authz_scope=(SERVER_ID, channel_id),
        )


def _setup(session_manager, mock_websocket):
    old = _connection(session_manager, mock_websocket)
    session = session_manager.create_session(old, USER_ID, INTENTS)
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    return session, dispatcher


def _resume(session_manager, mock_websocket, session_id):
    resumed = _connection(session_manager, mock_websocket)
    assert session_manager.resume_session(resumed, session_id, 0) is not None
    resumed.websocket.send_json.reset_mock()
    return resumed


@pytest.mark.asyncio
async def test_replay_rechecks_each_distinct_scope_once(
    session_manager, mock_websocket
):
    """Six frames in one channel cost one get_channel call, not six."""
    session, dispatcher = _setup(session_manager, mock_websocket)
    _record(session_manager, session.session_id, channel_id=CHANNEL_ID, count=6)
    _record(
        session_manager,
        session.session_id,
        channel_id=OTHER_CHANNEL_ID,
        count=2,
        start_seq=100,
    )
    resumed = _resume(session_manager, mock_websocket, session.session_id)

    servers = Mock()
    servers.get_channel = Mock(side_effect=lambda cid, uid: Mock(id=cid))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        sent = await dispatcher.replay_events(resumed, 0)

    # Every frame still replays (non-vacuity: the memo must not drop or
    # duplicate deliveries), and the private marker never crosses the wire.
    assert sent == 8
    wire = [call.args[0] for call in resumed.websocket.send_json.call_args_list]
    assert len(wire) == 8
    assert all(REPLAY_SCOPE_KEY not in frame for frame in wire)
    # One authoritative check per distinct scope, zero per extra frame.
    assert servers.get_channel.call_count == 2, (
        f"get_channel ran {servers.get_channel.call_count} times for 8 frames "
        "across 2 scopes; identical (user, scope) verdicts must be memoized "
        "within the replay"
    )
    checked = {call.args[0] for call in servers.get_channel.call_args_list}
    assert checked == {CHANNEL_ID, OTHER_CHANNEL_ID}


@pytest.mark.asyncio
async def test_replay_denied_scope_checked_once_and_still_withheld(
    session_manager, mock_websocket
):
    """A revoked channel is checked once and every frame stays withheld."""
    session, dispatcher = _setup(session_manager, mock_websocket)
    _record(session_manager, session.session_id, channel_id=CHANNEL_ID, count=4)
    resumed = _resume(session_manager, mock_websocket, session.session_id)

    servers = Mock()
    servers.get_channel = Mock(return_value=None)
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        sent = await dispatcher.replay_events(resumed, 0)

    assert sent == 0
    assert servers.get_channel.call_count == 1
    assert resumed.websocket.send_json.call_count == 0


@pytest.mark.asyncio
async def test_replay_scope_memo_does_not_leak_across_replays(
    session_manager, mock_websocket
):
    """The memo lives one replay call: a later RESUME re-checks fresh."""
    session, dispatcher = _setup(session_manager, mock_websocket)
    _record(session_manager, session.session_id, channel_id=CHANNEL_ID, count=3)
    resumed = _resume(session_manager, mock_websocket, session.session_id)

    servers = Mock()
    servers.get_channel = Mock(side_effect=lambda cid, uid: Mock(id=cid))
    with (
        patch("src.api.get_servers", return_value=servers),
        patch("src.api.get_messaging", return_value=None),
    ):
        assert await dispatcher.replay_events(resumed, 0) == 3
        assert servers.get_channel.call_count == 1

        # Access is revoked after the first replay; the next replay for the
        # same session must consult the authoritative source again rather
        # than serving the earlier grant from a lingering cache.
        servers.get_channel.side_effect = lambda cid, uid: None
        resumed.websocket.send_json.reset_mock()
        assert await dispatcher.replay_events(resumed, 0) == 0

    assert servers.get_channel.call_count == 2
    assert resumed.websocket.send_json.call_count == 0
