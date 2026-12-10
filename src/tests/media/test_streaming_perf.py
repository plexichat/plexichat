"""Bounded, zero-copy media response streaming.

Before: the attachment route sliced every generator chunk with ``chunk[a:b]``
(a full byte copy per range boundary), hard-coded a 64 KiB read, and only
closed seekable files when the whole body was consumed. After: a single
bounded iterator lives in ``src.core.media._streaming``, seekable files are
yielded exactly as ``read`` returns them, and range boundaries on push streams
are sliced through a ``memoryview``.
"""

import inspect
import io

import pytest

from src.core.media._streaming import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
    bounded_chunk_size,
    is_seekable_stream,
    iter_bounded_chunks,
)
from src.core.media.storage.encrypted import _GeneratorStream
from src.core.security.hardening import HardeningViolation


class _SeekableStub:
    """Minimal seekable stream that hands back pre-built byte objects."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self._pos = 0
        self.reads = []
        self.closed = False

    def read(self, size=-1):
        self.reads.append(size)
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if size >= 0 and len(chunk) > size:
            self._chunks.insert(0, chunk[size:])
            chunk = chunk[:size]
        self._pos += len(chunk)
        return chunk

    def seek(self, offset):
        self._pos = offset

    def tell(self):
        return self._pos

    def close(self):
        self.closed = True


def test_chunk_size_is_bounded():
    assert bounded_chunk_size() == DEFAULT_CHUNK_SIZE
    assert bounded_chunk_size(8192) == 8192
    assert bounded_chunk_size(MIN_CHUNK_SIZE) == MIN_CHUNK_SIZE
    assert bounded_chunk_size(MAX_CHUNK_SIZE) == MAX_CHUNK_SIZE
    for bad in (1, MAX_CHUNK_SIZE + 1, "abc", None.__class__):
        with pytest.raises((HardeningViolation, TypeError)):
            bounded_chunk_size(bad)


def test_seekable_files_are_read_in_bounded_zero_copy_chunks():
    first = b"A" * MIN_CHUNK_SIZE
    second = b"B" * MIN_CHUNK_SIZE
    stream = _SeekableStub([first, second])

    parts = list(
        iter_bounded_chunks(
            stream, skip=0, limit=MIN_CHUNK_SIZE + 100, chunk_size=MIN_CHUNK_SIZE
        )
    )

    assert [bytes(p) for p in parts] == [first, second[:100]]
    assert all(len(p) <= MIN_CHUNK_SIZE for p in parts)
    # The bytes object returned by read() is yielded verbatim, never sliced.
    assert parts[0] is first
    # Every read is capped by both the chunk size and the remaining limit.
    assert stream.reads == [MIN_CHUNK_SIZE, 100]


def test_seekable_stream_is_closed_when_generator_is_abandoned():
    stream = _SeekableStub([b"x" * MIN_CHUNK_SIZE, b"y" * MIN_CHUNK_SIZE])
    gen = iter_bounded_chunks(stream, skip=0, limit=2 * MIN_CHUNK_SIZE)

    assert next(gen) == b"x" * MIN_CHUNK_SIZE
    assert stream.closed is False
    gen.close()
    assert stream.closed is True


def test_range_boundary_on_push_stream_is_a_memoryview():
    a = b"0123456789"
    b = b"abcdefghij"
    c = b"ABCDEFGHIJ"
    yielded = []

    def source():
        yielded.append(a)
        yield a
        yielded.append(b)
        yield b
        yielded.append(c)
        yield c

    stream = source()
    parts = list(iter_bounded_chunks(stream, skip=15, limit=20))

    assert b"".join(bytes(p) for p in parts) == b"fghijABCDEFGHIJ"
    # The straddling chunk is a view over the original bytes (no copy), while
    # fully-consumed chunks are yielded as-is.
    assert isinstance(parts[0], memoryview)
    assert parts[0].obj is b
    assert parts[-1] is c


def test_push_stream_stops_at_limit_and_closes():
    class ClosingSource:
        def __init__(self):
            self.closed = False

        def __iter__(self):
            return self

        def __next__(self):
            return b"z" * 8

        def close(self):
            self.closed = True

    stream = ClosingSource()
    parts = list(iter_bounded_chunks(stream, skip=0, limit=10))

    assert [len(bytes(p)) for p in parts] == [8, 2]
    assert stream.closed is True


def test_zero_limit_closes_without_reading():
    stream = _SeekableStub([b"data"])
    assert list(iter_bounded_chunks(stream, skip=0, limit=0)) == []
    assert stream.closed is True
    assert stream.reads == []


def test_is_seekable_stream():
    assert is_seekable_stream(_SeekableStub([])) is True
    assert is_seekable_stream(iter([b"a"])) is False


class _InstrumentedGeneratorStream(_GeneratorStream):
    """Forward-only RawIOBase stream that records and rejects seeks."""

    def __init__(self, gen, seek_calls):
        super().__init__(gen)
        self.seek_calls = seek_calls

    def seek(self, offset, whence=0):
        self.seek_calls.append(offset)
        raise io.UnsupportedOperation("seek")


def test_encrypted_generator_stream_is_not_seekable():
    assert is_seekable_stream(_GeneratorStream(iter([b"x"]))) is False


def test_generator_stream_range_uses_push_path_without_seeking():
    seek_calls = []
    payload = b"0123456789" * 4
    stream = _InstrumentedGeneratorStream(
        iter([payload[0:10], payload[10:20], payload[20:30], payload[30:40]]),
        seek_calls,
    )

    parts = list(iter_bounded_chunks(stream, skip=15, limit=20))

    assert b"".join(bytes(part) for part in parts) == payload[15:35]
    # The push path walks chunks and never touches the unsupported seek().
    assert seek_calls == []


class _RecordingGeneratorStream(_GeneratorStream):
    """Forward-only RawIOBase stream that records every ``read`` size."""

    def __init__(self, gen):
        super().__init__(gen)
        self.read_sizes = []

    def read(self, n=-1):
        self.read_sizes.append(n)
        return super().read(n)


def test_file_like_push_stream_is_read_in_bounded_chunks():
    # ``_GeneratorStream`` is an io.RawIOBase, so ``for chunk in stream`` runs
    # IOBase.__next__ -> readline() -> read(1) per byte: the whole download was
    # decrypted one byte at a time. A file-like push stream must be consumed
    # through bounded reads instead.
    stream = _RecordingGeneratorStream(iter([b"x" * 4096] * 4))

    parts = list(iter_bounded_chunks(stream, skip=0, limit=64))

    assert b"".join(bytes(part) for part in parts) == b"x" * 64
    assert stream.read_sizes == [DEFAULT_CHUNK_SIZE]


def test_seekable_probe_that_raises_fails_closed():
    class _RaisingSeekable(_SeekableStub):
        def seekable(self):
            raise RuntimeError("boom")

    assert is_seekable_stream(_RaisingSeekable([])) is False


def test_legacy_hasattr_check_would_call_seek():
    # Non-vacuity: the old predicate accepted this forward-only RawIOBase
    # stream, so a skip>0 range would have called seek(15) and blown up.
    seek_calls = []
    stream = _InstrumentedGeneratorStream(iter([b"x"]), seek_calls)
    legacy_seekable = (
        not inspect.isgenerator(stream)
        and hasattr(stream, "read")
        and hasattr(stream, "seek")
        and hasattr(stream, "tell")
    )
    assert legacy_seekable is True
    with pytest.raises(io.UnsupportedOperation):
        stream.seek(15)
    assert seek_calls == [15]
