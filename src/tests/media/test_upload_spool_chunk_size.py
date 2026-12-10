"""Upload spool read-size regression guard.

The stream spool used a hard-coded 64 KiB read, putting per-chunk Python and
syscall overhead on the hot path of every upload larger than the in-memory
threshold. Measured on a 64 MiB payload, spooling to a temp file ran at
~197 MB/s with 64 KiB reads vs ~363 MB/s with 1 MiB reads; the in-memory path
(8 MiB payload) ran at ~209 MB/s vs ~505 MB/s. These tests pin the read size
structurally (recorded read sizes), never by timing.
"""

import hashlib
import io
import os

from src.core.media._upload import STREAM_READ_CHUNK_SIZE, _UploadMixin


class _RecordingStream(io.BytesIO):
    """BytesIO that records every requested read size."""

    def __init__(self, data):
        super().__init__(data)
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return super().read(size)


class _SpoolHost(_UploadMixin):
    """Bare mixin host: the spool helpers touch no manager state."""


def test_stream_read_chunk_size_is_one_mib():
    # 4 MiB reads measured no faster than 1 MiB, so 1 MiB is the tuned value;
    # lowering it back to 64 KiB would restore the measured regression.
    assert STREAM_READ_CHUNK_SIZE == 1024 * 1024


def test_temp_spool_reads_in_bounded_stream_chunks():
    payload = b"x" * (2 * STREAM_READ_CHUNK_SIZE + 7)
    stream = _RecordingStream(payload)

    path, size, digest, header = _SpoolHost()._read_stream_to_temp(stream)
    try:
        assert size == len(payload)
        assert digest == hashlib.sha256(payload).hexdigest()
        assert header == payload[:64]
        # Two full chunks, one short chunk, then the EOF probe -- every read
        # bounded by the tuned chunk size, none unbounded (size=-1).
        assert stream.read_sizes == [STREAM_READ_CHUNK_SIZE] * 4
    finally:
        os.unlink(path)


def test_memory_spool_reads_in_bounded_stream_chunks():
    payload = b"y" * (STREAM_READ_CHUNK_SIZE + 3)
    stream = _RecordingStream(payload)

    data, size, digest, header = _SpoolHost()._read_stream_to_memory(
        stream, max_bytes=4 * STREAM_READ_CHUNK_SIZE
    )

    assert data == payload
    assert size == len(payload)
    assert digest == hashlib.sha256(payload).hexdigest()
    assert header == payload[:64]
    # One full chunk, one short chunk, then the EOF probe.
    assert stream.read_sizes == [STREAM_READ_CHUNK_SIZE] * 3
