"""Encrypted attachment streams must open the stored object exactly once.

``EncryptedStorage.retrieve_stream`` used to peek the encryption header from a
first ``retrieve_stream`` call, close it, and then re-open the same object to
hand a fresh stream to the decryptor (and for small files it re-read the whole
blob through ``retrieve``).  On the attachment-serving path that doubles every
request's storage work: two opens plus a duplicated header parse per request,
which on S3 is two extra network round trips (HEAD + GET) per attachment.

The fix parses the header once and decrypts the rest of the *same* stream.  The
tests below count backend calls so the pre-fix double open fails, while the
decrypted bytes and the seekability of small (buffered) results stay pinned.
"""

from __future__ import annotations

import io

import pytest

from src.core.media.storage.encrypted import EncryptedStorage
from src.core.media.storage.local import LocalStorage
from src.utils.encryption.file_encryption import (
    FileEncryptor,
    Keyring,
    StreamingFileEncryptor,
)

pytestmark = [pytest.mark.media]

_PATH = "uploads/2026/12/attachment.bin"


class _CloseTrackingStream:
    """Proxy that records whether the owner explicitly closed the stream."""

    def __init__(self, inner) -> None:
        self._inner = inner
        self.closed = False

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def read(self, n: int = -1) -> bytes:
        return self._inner.read(n)

    def close(self) -> None:
        self.closed = True
        self._inner.close()


class _CountingBackend:
    """Delegate to a real storage backend while counting read calls."""

    def __init__(self, inner: LocalStorage) -> None:
        self._inner = inner
        self.exists_calls: list[str] = []
        self.retrieve_stream_calls: list[str] = []
        self.retrieve_calls: list[str] = []
        self.opened_streams: list[_CloseTrackingStream] = []

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def exists(self, path: str) -> bool:
        self.exists_calls.append(path)
        return self._inner.exists(path)

    def retrieve_stream(self, path: str):
        self.retrieve_stream_calls.append(path)
        stream, size = self._inner.retrieve_stream(path)
        tracked = _CloseTrackingStream(stream)
        self.opened_streams.append(tracked)
        return tracked, size

    def retrieve(self, path: str) -> bytes:
        self.retrieve_calls.append(path)
        return self._inner.retrieve(path)


@pytest.fixture
def encrypted_storage(tmp_path):
    """Encrypted local storage with an injectable, cheap keyring."""
    backend = _CountingBackend(LocalStorage(base_path=str(tmp_path / "uploads")))
    storage = EncryptedStorage(backend, enabled=False)
    keyring = Keyring(tmp_path / "keyring.json")
    storage._enabled = True
    storage._encryptor = FileEncryptor(keyring)
    storage._streaming_encryptor = StreamingFileEncryptor(keyring, chunk_size=1024)
    storage._streaming_threshold = 4096
    return storage, backend


def _drain(stream) -> bytes:
    try:
        return stream.read()
    finally:
        stream.close()


def test_small_encrypted_file_is_opened_once(encrypted_storage):
    storage, backend = encrypted_storage
    payload = b"small attachment payload" * 16

    storage.store(payload, _PATH, "application/octet-stream")
    backend.retrieve_stream_calls.clear()
    backend.retrieve_calls.clear()
    backend.opened_streams.clear()

    stream, size = storage.retrieve_stream(_PATH)

    assert size == len(payload)
    # Small blobs stay buffered so callers keep a seekable stream (Range).
    assert stream.seekable()
    assert _drain(stream) == payload
    # Before the fix: two retrieve_stream opens and one full retrieve re-read.
    assert backend.retrieve_stream_calls == [_PATH + ".enc"]
    assert backend.retrieve_calls == []
    # The decrypted payload is fully buffered in memory, so the storage handle
    # has no remaining consumer: it must be closed before the early return
    # (an S3 GET body left open strands its connection until GC).
    assert len(backend.opened_streams) == 1
    assert backend.opened_streams[0].closed


def test_streamed_encrypted_file_is_opened_once(encrypted_storage):
    storage, backend = encrypted_storage
    payload = bytes(range(256)) * 64  # 16 KiB > streaming threshold

    storage.store_stream(
        io.BytesIO(payload), _PATH, "application/octet-stream", len(payload)
    )
    backend.retrieve_stream_calls.clear()
    backend.retrieve_calls.clear()

    stream, size = storage.retrieve_stream(_PATH)

    assert size == len(payload)
    assert not stream.seekable()
    assert _drain(stream) == payload
    # Before the fix the header peek and the decryptor each opened the object.
    assert backend.retrieve_stream_calls == [_PATH + ".enc"]
    assert backend.retrieve_calls == []


def test_streamed_encrypted_file_early_close_releases_storage_handle(
    encrypted_storage,
):
    """Closing a streamed result must close the storage handle immediately.

    The streaming result is an ``io.RawIOBase`` adapter over the decrypting
    generator, and that generator's ``finally`` is what closes the stored
    object.  ``RawIOBase.close`` only flips the closed flag, so without
    propagation an early close (client disconnect, Range window satisfied)
    strands the handle -- an fd locally, a GET response body on S3 -- until
    the generator is garbage collected.
    """
    storage, backend = encrypted_storage
    payload = bytes(range(256)) * 64  # 16 KiB > streaming threshold

    storage.store_stream(
        io.BytesIO(payload), _PATH, "application/octet-stream", len(payload)
    )
    backend.opened_streams.clear()

    stream, size = storage.retrieve_stream(_PATH)
    assert size == len(payload)
    assert not stream.seekable()

    # Start decryption, then close before the stream is exhausted, exactly
    # like a client that disconnects mid-response.
    assert stream.read(32)
    stream.close()

    assert len(backend.opened_streams) == 1
    assert backend.opened_streams[0].closed


def test_legacy_unencrypted_file_still_serves(encrypted_storage):
    storage, backend = encrypted_storage
    payload = b"legacy plaintext attachment"

    backend.store(payload, _PATH, "application/octet-stream")

    stream, size = storage.retrieve_stream(_PATH)

    assert size == len(payload)
    assert _drain(stream) == payload
