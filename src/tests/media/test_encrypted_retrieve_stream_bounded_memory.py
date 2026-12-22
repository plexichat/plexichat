"""Encrypted reads must stream the ciphertext, never materialise it.

``EncryptedStorage.retrieve`` used to read the whole ``.enc`` object through
``backend.retrieve`` and then decrypt it into a second full in-memory buffer
(plus a ``getvalue`` copy), so peak memory grew to roughly twice the file
size. It now decrypts the chunked-AEAD payload from one storage stream into a
single output buffer, so peak stays at the decrypted size plus one chunk and
the stored object is opened exactly once. The returned bytes are unchanged.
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

_PATH = "uploads/2026/12/large-read.bin"
_PAYLOAD_SIZE = 32 * 1024 * 1024
_BLOCK = bytes(range(256)) * 4096  # 1 MiB deterministic pattern
# ``retrieve`` must return the plaintext, so its peak can never be below the
# output size; this ceiling bounds everything on top of it (one 1 MiB chunk
# plus the output buffer's growth slack). The pre-fix path held the whole
# ciphertext AND a second plaintext copy (~2x the payload), far above this.
_PEAK_OVERHEAD_CEILING = 8 * 1024 * 1024


class _CountingBackend:
    """Delegate to a real storage backend while counting read calls."""

    def __init__(self, inner: LocalStorage) -> None:
        self._inner = inner
        self.retrieve_calls: list[str] = []
        self.retrieve_stream_calls: list[str] = []

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def retrieve(self, path: str) -> bytes:
        self.retrieve_calls.append(path)
        return self._inner.retrieve(path)

    def retrieve_stream(self, path: str):
        self.retrieve_stream_calls.append(path)
        return self._inner.retrieve_stream(path)


@pytest.fixture
def encrypted_storage(tmp_path):
    """Encrypted local storage with a throwaway keyring and 1 MiB chunks."""
    backend = _CountingBackend(LocalStorage(base_path=str(tmp_path / "uploads")))
    storage = EncryptedStorage(backend, enabled=False)
    keyring = Keyring(tmp_path / "keyring.json")
    storage._enabled = True
    storage._encryptor = FileEncryptor(keyring)
    storage._streaming_encryptor = StreamingFileEncryptor(
        keyring, chunk_size=1024 * 1024
    )
    storage._streaming_threshold = 4096
    return storage, backend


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


def test_retrieve_peak_memory_is_bounded_and_bytes_exact(tmp_path, encrypted_storage):
    storage, backend = encrypted_storage
    source = tmp_path / "source.bin"
    expected = _write_pattern(source, _PAYLOAD_SIZE)
    with open(source, "rb") as handle:
        storage.store_stream(handle, _PATH, "application/octet-stream", _PAYLOAD_SIZE)

    backend.retrieve_calls.clear()
    backend.retrieve_stream_calls.clear()

    tracemalloc.start()
    try:
        data = storage.retrieve(_PATH)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert hashlib.sha256(data).hexdigest() == expected
    assert peak < len(data) + _PEAK_OVERHEAD_CEILING, (
        f"retrieve peaked at {peak / 1024 / 1024:.1f} MiB for a "
        f"{_PAYLOAD_SIZE // (1024 * 1024)} MiB payload; the ciphertext must be "
        f"streamed, not materialised"
    )
    # Structural proof, independent of allocator noise: the whole ciphertext
    # is never fetched, and the object is opened exactly once.
    assert backend.retrieve_calls == []
    assert backend.retrieve_stream_calls == [_PATH + ".enc"]


def test_retrieve_round_trips_unaligned_payload(tmp_path, encrypted_storage):
    storage, _backend = encrypted_storage
    size = 3 * 1024 * 1024 + 12345  # off the chunk boundary
    source = tmp_path / "odd.bin"
    expected = _write_pattern(source, size)
    with open(source, "rb") as handle:
        storage.store_stream(handle, _PATH, "application/octet-stream", size)

    data = storage.retrieve(_PATH)

    assert len(data) == size
    assert hashlib.sha256(data).hexdigest() == expected


def test_retrieve_reads_legacy_single_shot_blob(tmp_path, encrypted_storage):
    """The legacy PXENC format still decrypts byte-for-byte."""
    storage, backend = encrypted_storage
    payload = b"legacy attachment payload" * 100
    aad = storage._get_aad(_PATH)
    result = storage._encryptor.encrypt(payload, aad)
    blob = storage._encryptor.serialize_header(result.header) + result.encrypted_data
    backend.store(blob, _PATH + ".enc", "application/octet-stream")

    assert storage.retrieve(_PATH) == payload
