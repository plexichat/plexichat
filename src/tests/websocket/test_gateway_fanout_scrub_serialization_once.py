"""Fan-out reuses one scrubbed payload per viewer class.

A privileged frame handed to many sockets used to be rebuilt and re-serialized
once per viewer, even though every viewer denied MESSAGE_CONTENT needs the very
same scrubbed frame. The observable counts are the number of ``json.dumps``
calls for a compressed fan-out and the identity of the scrubbed frame object;
the per-viewer payloads are asserted so stripping is not weakened.
"""

import json
from unittest.mock import AsyncMock

import pytest

from src.api.websocket import connection as connection_module
from src.api.websocket.connection import Connection, ConnectionState
from src.core.events.types import GatewayIntent

pytestmark = pytest.mark.websocket

_NOTIFICATION = {
    "op": 0,
    "t": "NOTIFICATION_CREATE",
    "d": {
        "id": "5",
        "title": "You were mentioned",
        "content": "secret preview body",
        "content_preview": "secret preview body",
        "link": "/channels/10/20/99",
    },
}


def _connection(name, intents, compress=False):
    ws = AsyncMock()
    conn = Connection(
        websocket=ws,
        connection_id=name,
        state=ConnectionState.READY,
        user_id=7,
        intents=intents,
        compress=compress,
    )
    conn.is_selftest = True
    return conn, ws


class _Zlib:
    def compress(self, _data):
        return b""

    def flush(self, _mode):
        return b""


def _frame():
    return json.loads(json.dumps(_NOTIFICATION))


@pytest.mark.asyncio
async def test_denied_viewers_share_one_scrubbed_serialization(monkeypatch):
    for _name in ("_scrubbed_frame_cache", "_shared_serialize_cache"):
        _cache = getattr(connection_module, _name, None)
        if _cache is not None:
            _cache.clear()
    frame = _frame()
    real_dumps = json.dumps
    calls = []

    def counting_dumps(*args, **kwargs):
        calls.append(1)
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(json, "dumps", counting_dumps)

    conns = []
    for i in range(6):
        conn, _ = _connection(f"c{i}", int(GatewayIntent.GUILD_MESSAGES), True)
        conn._zlib_context = _Zlib()
        conns.append(conn)

    for conn in conns:
        assert await conn.send_json(frame) is True

    # Six denied viewers used to pay six json.dumps calls; one shared scrubbed
    # frame pays exactly one.
    assert len(calls) == 1, f"identical scrubbed frame serialized {len(calls)} times"


@pytest.mark.asyncio
async def test_mixed_viewers_keep_viewer_specific_payloads():
    for _name in ("_scrubbed_frame_cache", "_shared_serialize_cache"):
        _cache = getattr(connection_module, _name, None)
        if _cache is not None:
            _cache.clear()
    frame = _frame()

    full_conn, full_ws = _connection(
        "full", int(GatewayIntent.GUILD_MESSAGES | GatewayIntent.MESSAGE_CONTENT)
    )
    denied_conn, denied_ws = _connection("denied", int(GatewayIntent.GUILD_MESSAGES))
    denied_conn2, denied_ws2 = _connection("denied2", int(GatewayIntent.GUILD_MESSAGES))

    assert await full_conn.send_json(frame) is True
    assert await denied_conn.send_json(frame) is True
    assert await denied_conn2.send_json(frame) is True

    full = full_ws.send_json.await_args.args[0]
    scrubbed = denied_ws.send_json.await_args.args[0]
    scrubbed2 = denied_ws2.send_json.await_args.args[0]

    assert full is frame
    assert full["d"]["content"] == "secret preview body"
    assert scrubbed["d"]["content"] is None
    assert scrubbed["d"]["content_preview"] is None
    assert scrubbed["d"]["title"] == "You were mentioned"
    assert scrubbed["d"]["id"] == "5"
    # Two denied viewers share the exact scrubbed object; stripping is intact.
    assert scrubbed is scrubbed2
    assert scrubbed is not full
