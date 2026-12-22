"""Receive-loop frame contract for the gateway.

``gateway._message_loop`` is the only place a raw WebSocket frame becomes an
opcode call. The helper-level tests cover ``decode_gateway_frame`` and
``validate_parsed_structure`` in isolation; these pin the loop's own decisions:

* malformed text (invalid JSON, non-object JSON, missing ``op``) closes with
  ``4002 DECODE_ERROR`` and never reaches the handler;
* an unknown opcode closes with ``4001 UNKNOWN_OPCODE``;
* binary frames are documented as accepted: uncompressed JSON is parsed
  directly and zlib-compressed frames are inflated first, both reaching the
  handler with the decoded opcode/payload;
* a binary frame that is not a JSON object, is not UTF-8/JSON, or decompresses
  to garbage is closed with the matching code rather than crashing the loop;
* an oversized frame is closed with ``4019 MESSAGE_TOO_BIG`` on both
  transports, before any parsing.
"""

import json
import zlib

import pytest

from src.api.websocket import gateway as gateway_mod
from src.api.websocket.boundaries import MAX_DECOMPRESSED_BYTES, MAX_FRAME_BYTES
from src.api.websocket.compression import compress_payload
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.handlers import OpcodeHandler
from src.api.websocket.opcodes import GatewayCloseCode, GatewayOpcode
from src.api.websocket.session import SessionManager


class _FrameSocket:
    """Feeds pre-built receive messages, then reports a disconnect."""

    def __init__(self, *frames):
        self._frames = list(frames)
        self.close_calls = []

    async def receive(self):
        if self._frames:
            return self._frames.pop(0)
        return {"type": "websocket.disconnect"}

    async def close(self, code=1000, reason=""):
        self.close_calls.append((code, reason))


class _RecordingHandler:
    """Captures exactly which opcode/payload the loop dispatched."""

    def __init__(self):
        self.calls = []

    async def handle(self, connection, opcode, payload):
        self.calls.append((opcode, payload))
        return None, None, None


def _connection(*frames) -> Connection:
    connection = Connection(
        websocket=_FrameSocket(*frames),
        connection_id="frame-contract",
        heartbeat_interval_ms=45000,
    )
    connection.state = ConnectionState.CONNECTED
    return connection


def _text(value: str):
    return {"type": "websocket.receive", "text": value}


def _binary(value: bytes):
    return {"type": "websocket.receive", "bytes": value}


async def _drive(connection, handler) -> None:
    await gateway_mod._message_loop(connection, handler, None)


def _only_close_code(connection) -> int:
    assert len(connection.websocket.close_calls) == 1
    return connection.websocket.close_calls[0][0]


# --- text frames -----------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",  # valid JSON, not an object
        "42",
        '"text"',
        "null",
        '{"d": 1}',  # object without an opcode
    ],
)
async def test_malformed_text_frame_closes_with_decode_error(text):
    connection = _connection(_text(text))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.DECODE_ERROR)
    assert handler.calls == []


@pytest.mark.asyncio
async def test_unknown_text_opcode_closes_with_unknown_opcode():
    connection = _connection(_text(json.dumps({"op": 12345, "d": {}})))

    await _drive(connection, OpcodeHandler(session_manager=SessionManager()))

    assert _only_close_code(connection) == int(GatewayCloseCode.UNKNOWN_OPCODE)


@pytest.mark.asyncio
async def test_valid_text_frame_reaches_handler():
    connection = _connection(_text(json.dumps({"op": 1, "d": 7})))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert handler.calls == [(int(GatewayOpcode.HEARTBEAT), 7)]
    assert connection.websocket.close_calls == []


@pytest.mark.asyncio
async def test_oversized_text_frame_closes_with_message_too_big():
    connection = _connection(_text("x" * (MAX_FRAME_BYTES + 1)))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.MESSAGE_TOO_BIG)
    assert handler.calls == []


# --- binary frames ---------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"\xff\xfe",  # not UTF-8
        b"null",  # decodes to None: explicitly refused
        b"[]",  # not an object
        b"42",
    ],
)
async def test_malformed_binary_frame_closes_with_decode_error(raw):
    connection = _connection(_binary(raw))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.DECODE_ERROR)
    assert handler.calls == []


@pytest.mark.asyncio
async def test_uncompressed_binary_frame_is_dispatched():
    connection = _connection(_binary(json.dumps({"op": 1, "d": None}).encode()))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert handler.calls == [(int(GatewayOpcode.HEARTBEAT), None)]


@pytest.mark.asyncio
async def test_compressed_binary_frame_is_inflated_before_dispatch():
    connection = _connection(_binary(compress_payload({"op": 1, "d": {"seq": 9}})))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert handler.calls == [(int(GatewayOpcode.HEARTBEAT), {"seq": 9})]


@pytest.mark.asyncio
async def test_corrupt_compressed_binary_frame_closes_with_decode_error():
    # zlib header so ``is_compressed`` accepts it, then an invalid stream:
    # the decompressor reports no payload, which the loop treats as a decode
    # error.
    connection = _connection(_binary(b"\x78\x9c" + b"\x00" * 64))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.DECODE_ERROR)
    assert handler.calls == []


@pytest.mark.asyncio
async def test_compressed_zip_bomb_closes_with_message_too_big():
    # A valid zlib stream whose inflated form exceeds the decompressed
    # ceiling: the raw frame stays under the 256 KiB wire limit, so only the
    # post-inflate bound can catch it.
    bomb = compress_payload({"d": "A" * (MAX_DECOMPRESSED_BYTES + 1)})
    connection = _connection(_binary(bomb))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.MESSAGE_TOO_BIG)
    assert handler.calls == []


@pytest.mark.asyncio
async def test_oversized_binary_frame_closes_with_message_too_big():
    connection = _connection(_binary(b"x" * (MAX_FRAME_BYTES + 1)))
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.MESSAGE_TOO_BIG)
    assert handler.calls == []


# --- nesting bombs ---------------------------------------------------------


def _deep_json(depth: int = 60_000) -> str:
    """Tiny in bytes, deep enough to overflow CPython's JSON scanner."""
    return '{"op": 2, "d": ' + "[" * depth + "0" + "]" * depth + "}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "frame",
    [
        _text(_deep_json()),
        _binary(_deep_json().encode()),
        _binary(zlib.compress(_deep_json().encode())),
    ],
    ids=["text", "binary", "binary-zlib"],
)
async def test_deeply_nested_frame_closes_with_decode_error(frame, monkeypatch):
    # Every transport must answer a nesting bomb with a clean 4002 instead of
    # letting RecursionError escape the loop as an internal error. Admit the
    # frame past the byte guards so only its SHAPE is under test.
    import src.api.websocket.compression as compression_mod

    monkeypatch.setattr(
        compression_mod,
        "_get_limits",
        lambda: (MAX_FRAME_BYTES, MAX_DECOMPRESSED_BYTES),
    )
    connection = _connection(frame)
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert _only_close_code(connection) == int(GatewayCloseCode.DECODE_ERROR)
    assert handler.calls == []


@pytest.mark.asyncio
async def test_disconnect_stops_the_loop_without_closing():
    connection = _connection()
    handler = _RecordingHandler()

    await _drive(connection, handler)

    assert handler.calls == []
    assert connection.websocket.close_calls == []
