"""Encrypted streaming storage must not buffer the whole upload in memory.

``EncryptedStorage.store_stream`` encrypted the payload into an ``io.BytesIO``
and only handed that buffer to the storage backend.  Peak memory therefore
grew with the file: through the real chunked upload route a 200 MiB upload
measured ~219 MiB peak against ~21 MiB for the same upload on the plaintext
backend.  Encryption now streams into a disk-backed temporary spool, so only
one encryption chunk is resident while the backend copies the ciphertext out,
and the stored bytes are unchanged.
"""

from __future__ import annotations

import hashlib

import pytest
import tracemalloc

from src.core.media.storage.encrypted import EncryptedStorage
from src.core.media.storage.local import LocalStorage
from src.utils.encryption.file_encryption import (
    FileEncryptor,
    Keyring,
    StreamingFileEncryptor,
)

pytestmark = [pytest.mark.media]

_PATH = "uploads/2026/12/large.bin"
_PAYLOAD_SIZE = 32 * 1024 * 1024
_BLOCK = bytes(range(256)) * 4096  # 1 MiB deterministic pattern
_READ_SIZE = 64 * 1024
# The pre-fix ``io.BytesIO`` held the whole payload (32 MiB+); a bounded
# implementation stays around one 1 MiB encryption chunk plus interpreter
# overhead.
_PEAK_CEILING = 8 * 1024 * 1024


@pytest.fixture
def encrypted_storage(tmp_path):
    """Encrypted local storage with a throwaway keyring and 1 MiB chunks."""
    backend = LocalStorage(base_path=str(tmp_path / "uploads"))
    storage = EncryptedStorage(backend, enabled=False)
    keyring = Keyring(tmp_path / "keyring.json")
    storage._enabled = True
    storage._encryptor = FileEncryptor(keyring)
    storage._streaming_encryptor = StreamingFileEncryptor(
        keyring, chunk_size=1024 * 1024
    )
    storage._streaming_threshold = 4096
    return storage


def _write_pattern(path, size: int) -> str:
    """Write ``size`` deterministic bytes and return their SHA-256."""
    digest = hashlib.sha256()
    with open(path, "wb") as handle:
        written = 0
        while written < size:
            block = _BLOCK[: min(len(_BLOCK), size - written)]
            handle.write(block)
            digest.update(block)
            written += len(block)
    return digest.hexdigest()


def _stream_digest(stream) -> str:
    digest = hashlib.sha256()
    try:
        while True:
            chunk = stream.read(_READ_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        stream.close()
    return digest.hexdigest()


def test_store_stream_peak_memory_is_bounded(tmp_path, encrypted_storage):
    source = tmp_path / "source.bin"
    expected = _write_pattern(source, _PAYLOAD_SIZE)

    tracemalloc.start()
    try:
        with open(source, "rb") as handle:
            encrypted_storage.store_stream(
                handle, _PATH, "application/octet-stream", _PAYLOAD_SIZE
            )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak < _PEAK_CEILING, (
        f"store_stream peaked at {peak / 1024 / 1024:.1f} MiB for a "
        f"{_PAYLOAD_SIZE // (1024 * 1024)} MiB upload; encryption must not "
        f"buffer the whole file"
    )

    # The stored bytes are unchanged: decrypting yields the exact source.
    stored_stream, stored_size = encrypted_storage.retrieve_stream(_PATH)
    assert stored_size == _PAYLOAD_SIZE
    assert _stream_digest(stored_stream) == expected

    # And they really are ciphertext at rest, with the full payload stored.
    on_disk = (tmp_path / "uploads" / (_PATH + ".enc")).stat().st_size
    assert on_disk > _PAYLOAD_SIZE


def test_store_stream_round_trips_unaligned_payload(tmp_path, encrypted_storage):
    """A payload that is not a multiple of the encryption chunk still round-trips."""
    size = 3 * 4096 + 17  # above the streaming threshold, off the chunk boundary
    source = tmp_path / "odd.bin"
    expected = _write_pattern(source, size)

    with open(source, "rb") as handle:
        encrypted_storage.store_stream(handle, _PATH, "application/octet-stream", size)

    stored_stream, stored_size = encrypted_storage.retrieve_stream(_PATH)
    assert stored_size == size
    assert _stream_digest(stored_stream) == expected
