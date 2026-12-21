"""Regression tests for WebSocket boundary/decompression hardening gaps.

Covers two real weaknesses that let attacker-controlled input slip past the
gateway's defense-in-depth helpers:

1. ``validate_session_id`` used ``re.match`` with a ``$``-anchored pattern.
   Python's ``$`` also matches *before a trailing newline*, so a session id
   like ``"deadbeef\\n"`` was accepted and flowed into Valkey keys/log lines.
2. The explicit decompression size limits (``max_size`` /
   ``max_decompressed_size``) were used verbatim, so a caller (or config path)
   passing an oversized value silently disabled the zip-bomb ceiling; the
   streaming decompressor also accumulated compressed input in an unbounded
   buffer while waiting for a sync-flush marker.
"""

import asyncio
import json
import threading
import time
import zlib
from types import SimpleNamespace

import pytest

from src.api.websocket import gateway as gateway_mod
from src.api.websocket.boundaries import (
    MAX_DECOMPRESSED_BYTES,
    validate_session_id,
)
from src.api.websocket.compression import (
    DECOMPRESS_OFFLOAD_MIN_BYTES,
    CompressionError,
    ZlibCompressor,
    ZlibDecompressor,
    decompress_payload,
)
from src.api.websocket.connection import ConnectionState
from src.core.security.hardening import HardeningViolation


# --- 1. session id must be fully hex, with no trailing newline -------------


@pytest.mark.parametrize(
    "value",
    [
        "deadbeef\n",  # ``$`` matched before this trailing newline
        "deadbeef\r\n",  # CR + LF
        "a" * 32 + "\n",  # otherwise-valid length, one trailing newline
        "ab\ncd",  # embedded control character
    ],
)
def test_session_id_rejects_trailing_or_embedded_newline(value):
    with pytest.raises(HardeningViolation):
        validate_session_id(value)


def test_session_id_still_accepts_valid_hex():
    assert validate_session_id("deadbeef") == "deadbeef"
    assert validate_session_id("a" * 32) == "a" * 32


# --- 2a. explicit decompression limits cannot disable the bomb ceiling ----


def _bomb_payload():
    """A valid JSON object whose decompressed form exceeds the ceiling."""
    raw = json.dumps({"d": "A" * (MAX_DECOMPRESSED_BYTES + 1)}).encode("utf-8")
    return zlib.compress(raw)


def test_decompress_payload_clamps_explicit_oversized_limit():
    with pytest.raises(CompressionError):
        decompress_payload(_bomb_payload(), max_size=10**9)


def test_streaming_decompressor_clamps_explicit_oversized_limit():
    stream = ZlibCompressor().compress({"d": "A" * (MAX_DECOMPRESSED_BYTES + 1)})
    with pytest.raises(CompressionError):
        ZlibDecompressor(max_decompressed_size=10**9).decompress(stream)


# --- 2b. streaming buffer cannot grow without bound -----------------------


def test_streaming_decompressor_bounds_pending_buffer():
    decompressor = ZlibDecompressor()
    # Each chunk is individually small (would pass the raw-frame ceiling), but
    # without a cumulative bound the pending buffer grows until the socket is
    # closed. Repeated chunks that never carry the sync-flush marker must be
    # refused once the buffer ceiling is crossed.
    with pytest.raises(CompressionError):
        for _ in range(16):
            decompressor.decompress(b"x" * 60000)


def test_streaming_decompressor_still_handles_normal_message():
    stream = ZlibCompressor().compress({"op": 1, "d": {"ok": True}})
    assert ZlibDecompressor().decompress(stream) == {"op": 1, "d": {"ok": True}}


# --- 3. inbound decompression does not monopolise the event loop -----------
# The event-loop census measured a burst of twenty 200 KB inbound frames at
# ~29 ms of loop-blocking zlib work: every other connection on the worker
# stalled for that whole window. Large frames are now inflated on the loop's
# default executor (zlib releases the GIL), while small frames stay inline so
# they do not pay for a thread hop.


def _compressed_looking_frame(size: int) -> bytes:
    """Bytes that pass ``is_compressed`` and the raw-frame ceiling."""
    assert size >= 2
    return b"\x78\x9c" + b"x" * (size - 2)


class _OneFrameSocket:
    """Yields one binary frame, then a disconnect."""

    def __init__(self, frame: bytes) -> None:
        self._frames = [{"type": "websocket.receive", "bytes": frame}]

    async def receive(self):
        if self._frames:
            return self._frames.pop(0)
        return {"type": "websocket.disconnect"}


class _NoopHandler:
    async def handle(self, connection, opcode, payload):
        return None, None, None


async def _drive_message_loop(monkeypatch, frame: bytes):
    """Run one frame through the real receive loop; report where it inflated.

    Returns ``(inflate_thread, ticks)`` where ``ticks`` counts 1 ms ticker
    iterations that ran while the frame was being processed.
    """
    import src.api.websocket.compression as compression_mod

    seen = {}

    def slow_decompress(data, max_size=None):
        seen["thread"] = threading.current_thread()
        time.sleep(0.05)
        return {"op": 1, "d": {"ok": True}}

    monkeypatch.setattr(compression_mod, "decompress_payload", slow_decompress)

    connection = SimpleNamespace(
        state=ConnectionState.CONNECTED,
        connection_id="offload-test",
        websocket=_OneFrameSocket(frame),
    )

    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.001)
            ticks += 1

    task = asyncio.create_task(ticker())
    await asyncio.sleep(0)  # let the ticker reach its first sleep
    try:
        await gateway_mod._message_loop(connection, _NoopHandler(), None)
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    return seen["thread"], ticks


@pytest.mark.asyncio
async def test_large_inbound_frame_decompresses_off_the_event_loop(monkeypatch):
    loop_thread = threading.current_thread()
    # The threshold only matters if a frame carrying it is still admitted by
    # the raw-frame ceiling; assert before allocating anything.
    from src.api.websocket.boundaries import MAX_FRAME_BYTES

    assert 0 < DECOMPRESS_OFFLOAD_MIN_BYTES <= MAX_FRAME_BYTES
    frame = _compressed_looking_frame(DECOMPRESS_OFFLOAD_MIN_BYTES)

    inflate_thread, ticks = await _drive_message_loop(monkeypatch, frame)

    assert inflate_thread is not loop_thread
    # The loop kept ticking while the worker slept; inline inflation would
    # have frozen it for the whole 50 ms.
    assert ticks >= 5


@pytest.mark.asyncio
async def test_small_inbound_frame_decompresses_inline(monkeypatch):
    loop_thread = threading.current_thread()
    frame = _compressed_looking_frame(1024)

    inflate_thread, ticks = await _drive_message_loop(monkeypatch, frame)

    # Below the threshold the work stays on the loop: no thread hop.
    assert inflate_thread is loop_thread
    assert ticks == 0
