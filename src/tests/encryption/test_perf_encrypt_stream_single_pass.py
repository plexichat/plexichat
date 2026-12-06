"""PERF: encrypt_stream hashes the plaintext in the same pass as it encrypts.

``StreamingFileEncryptor.encrypt_stream`` encrypted the whole input and then
rewound it and read it again to compute the plaintext SHA-256.  On the media
upload write path that doubles the I/O (and the digest is only consumed by
tests).  Hashing each chunk as it is encrypted produces the identical digest
with a single pass over the input.
"""

from __future__ import annotations

import hashlib
import io

import pytest

from src.utils.encryption.file_encryption import (
    Keyring,
    StreamingFileEncryptor,
)

pytestmark = [pytest.mark.encryption]


class _CountingStream(io.BytesIO):
    """Seekable stream that counts every byte handed out by ``read``."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.bytes_read = 0

    def read(self, n: int = -1) -> bytes:
        chunk = super().read(n)
        self.bytes_read += len(chunk)
        return chunk


@pytest.fixture
def encryptor(tmp_path) -> StreamingFileEncryptor:
    return StreamingFileEncryptor(
        Keyring(tmp_path / "keyring.json"), chunk_size=1024
    )


def test_encrypt_stream_reads_plaintext_once(encryptor):
    payload = b"single-pass upload payload " * 256
    source = _CountingStream(payload)
    output = io.BytesIO()

    metadata = encryptor.encrypt_stream(source, output, len(payload))

    # Value invariant: the returned digest is still SHA-256 of the plaintext.
    assert metadata["checksum"] == hashlib.sha256(payload).hexdigest()
    assert metadata["chunks"] > 1
    # Work invariant: every plaintext byte was read exactly once.
    assert source.bytes_read == len(payload), (
        f"read {source.bytes_read} bytes for a {len(payload)}-byte payload; "
        "the checksum pass must not re-read the stream"
    )
