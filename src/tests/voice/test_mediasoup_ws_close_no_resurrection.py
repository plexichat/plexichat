"""A closed mediasoup WebSocket adapter must stay closed.

``MediasoupWSAdapter.close()`` closes every signaling websocket and clears
``_connections``/``_rooms``/``_message_handlers``, but ``_connect()`` lazily
*creates* a fresh websocket (plus a receiver task) whenever the connection
key is absent -- the same resurrection shape fixed for the HTTP SFU
adapters' ``_get_session`` (commit ``144c8c234``) and for
``SignalingManager._get_sfu``. A stale holder of the closed adapter calling
``join_room()`` -- or a ``health_check()`` probe, which also goes through
``_connect()`` -- silently opened a brand-new signaling session to the SFU
on an adapter operators believe is shut down.

``close()`` must therefore latch a closed flag that ``_connect()`` consults
before connecting. The latch is set after recording/socket teardown, which
still needs the live connections. Re-opening builds a new adapter, so no
legitimate flow needs a closed instance back.
"""

import asyncio
import sys
import types

import pytest

from src.core.voice.signaling.sfu.mediasoup_ws.adapter import MediasoupWSAdapter


class _FakeWebSocket:
    def __aiter__(self):
        return self

    async def __anext__(self):
        raise StopAsyncIteration

    async def close(self):
        pass


@pytest.fixture
def fake_websockets(monkeypatch):
    calls = []

    async def fake_connect(url, **kwargs):
        calls.append(url)
        return _FakeWebSocket()

    module = types.ModuleType("websockets")
    module.connect = fake_connect
    monkeypatch.setitem(sys.modules, "websockets", module)
    return calls


def _make_adapter():
    # Match the house style for this adapter's tests: bypass __init__
    # (which builds an SSL context) and seed only the state under test.
    adapter = MediasoupWSAdapter.__new__(MediasoupWSAdapter)
    adapter._ws_url = "wss://localhost:4443"
    adapter._timeout = 5
    adapter._origin = "https://localhost:4443"
    adapter._ssl_context = None
    adapter._closed = False
    adapter._connections = {}
    adapter._rooms = {}
    adapter._recordings = {}
    adapter._recording_teardown_failures = {}
    adapter._message_handlers = {}
    adapter._receiver_tasks = {}
    return adapter


def test_connect_after_close_raises_and_opens_nothing(fake_websockets):
    adapter = _make_adapter()
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        asyncio.run(adapter._connect("voice_1", "user_1"))

    assert fake_websockets == []
    assert adapter._connections == {}
    assert adapter._receiver_tasks == {}


def test_join_room_after_close_raises_and_opens_nothing(fake_websockets):
    adapter = _make_adapter()
    asyncio.run(adapter.close())
    asyncio.run(adapter.close())

    with pytest.raises(RuntimeError, match="closed"):
        asyncio.run(adapter.join_room("voice_1", "user_1"))

    assert fake_websockets == []
    assert adapter._connections == {}


def test_health_check_after_close_fails_without_connecting(fake_websockets):
    adapter = _make_adapter()
    asyncio.run(adapter.close())

    assert asyncio.run(adapter.health_check()) is False
    assert fake_websockets == []


def test_fresh_adapter_still_connects(fake_websockets):
    closed_adapter = _make_adapter()
    asyncio.run(closed_adapter.close())

    fresh = _make_adapter()

    async def connect_and_settle():
        connection = await fresh._connect("voice_1", "user_1")
        # Let the receiver task observe the empty fake stream and exit.
        await asyncio.sleep(0)
        return connection

    connection = asyncio.run(connect_and_settle())
    assert len(fake_websockets) == 1
    # The fake stream ends immediately, so the receiver task has already
    # deregistered the connection by the time _connect returns; the
    # returned object is what proves the fresh adapter was not refused.
    assert connection.room_id == "voice_1"
    assert connection.peer_id == "user_1"
