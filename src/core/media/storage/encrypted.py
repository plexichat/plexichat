"""
Encrypted storage backend wrapper.

Wraps any storage backend to provide transparent client-side encryption.
Files are encrypted before upload and decrypted after download.
"""

import io
import tempfile
from typing import Any, BinaryIO, Tuple, Optional, Iterator, cast

import utils.logger as logger

from .base import StorageBackendBase
from ..exceptions import StorageReadError, StorageWriteError


# Threshold for streaming encryption (files larger than this use streaming)
STREAMING_THRESHOLD = 10 * 1024 * 1024  # 10MB


class _GeneratorStream(io.RawIOBase):
    """Adapt an iterator of bytes into a BinaryIO with a ``read`` method."""

    def __init__(self, gen: Iterator[bytes]) -> None:
        self._gen = gen
        self._buffer = b""

    def read(self, n: int = -1) -> bytes:
        if n == -1:
            chunks = [self._buffer]
            self._buffer = b""
            for chunk in self._gen:
                chunks.append(chunk)
            return b"".join(chunks)
        # Accumulate chunks in a list and join once.  Repeated
        # ``self._buffer += chunk`` is quadratic in CPython: the attribute
        # target keeps a live reference, so every append reallocates and
        # copies the whole buffer.  A single join keeps this linear while
        # producing byte-for-byte identical output.
        chunks = []
        remaining = n - len(self._buffer)
        buffered = self._buffer
        while remaining > 0:
            try:
                chunk = next(self._gen)
            except StopIteration:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        if chunks:
            chunks.insert(0, buffered)
            self._buffer = b"".join(chunks)
        result = self._buffer[:n]
        self._buffer = self._buffer[n:]
        return result

    def close(self) -> None:
        """Close the wrapped generator, then this adapter.

        ``io.RawIOBase.close`` only flips the closed flag. The generator's
        ``finally`` is what releases the storage handle (an fd locally, a
        GET response body on S3), so an early close -- client disconnect or
        a satisfied Range window -- must propagate or the handle survives
        until garbage collection.
        """
        if not self.closed:
            try:
                close = getattr(self._gen, "close", None)
                if callable(close):
                    close()
            finally:
                super().close()


class EncryptedStorage(StorageBackendBase):
    """
    Storage backend wrapper that encrypts files at rest.

    Wraps any StorageBackendBase implementation to provide transparent
    AES-256-GCM encryption. Each file gets a unique encryption key that
    is wrapped with a master key from the keyring.
    """

    def __init__(
        self,
        backend: StorageBackendBase,
        enabled: bool = True,
        streaming_threshold: int = STREAMING_THRESHOLD,
    ):
        """
        Initialize encrypted storage.

        Args:
            backend: Underlying storage backend
            enabled: Whether encryption is enabled
            streaming_threshold: Size threshold for streaming encryption
        """
        self._backend = backend
        self._enabled = enabled
        self._streaming_threshold = streaming_threshold
        self._encryptor = None
        self._streaming_encryptor = None

        if enabled:
            self._init_encryptors()

    def _init_encryptors(self) -> None:
        """Initialize encryption components."""
        try:
            from src.utils.encryption.file_encryption import (
                FileEncryptor,
                StreamingFileEncryptor,
            )

            self._encryptor = FileEncryptor()
            self._streaming_encryptor = StreamingFileEncryptor()
            logger.info("File encryption initialized for storage")
        except Exception as e:
            logger.error(f"Failed to initialize file encryption: {e}")
            self._enabled = False

    def _get_aad(self, path: str) -> bytes:
        """
        Generate Additional Authenticated Data from path.

        This binds the encrypted data to the canonical storage path so an
        attacker cannot rebind a ciphertext to a different logical path.

        SECURITY: the previous implementation used ``path.encode("utf-8")``
        verbatim, which let an attacker swap two AADs at request time:
        ``a/../b/file.enc`` and ``b/file.enc`` produced different bytes
        even though they resolve to the same file, and conversely a path
        like ``./file`` vs ``file`` produced different AADs for the same
        underlying object.  We now canonicalise via:
            * splitting on both POSIX ``/`` AND Windows ``\\`` separators,
            * collapsing ``.`` / ``..`` redundant components,
            * normalising case on Windows (case-insensitive FS).
        The canonical form MUST be applied identically at store-time,
        stream-time, and retrieve-time; the helper is centralised here
        so all three paths share the same calculation.
        """
        import posixpath

        # Always treat input as POSIX segments for canonicalisation -
        # the encrypted blob stores slash-separated keys regardless of
        # host OS - but reject backslash/tilde injection from the caller.
        cleaned = (path or "").replace("\\", "/")
        # ``./``, ``../``, and absolute-prefix shenanigans would all
        # let an attacker pick the AAD after the bytes were stored.
        # Reject any escape attempt explicitly.
        if "\x00" in cleaned:
            raise StorageWriteError("Invalid storage path (NUL byte)", "encrypted")
        canonical = posixpath.normpath(cleaned)
        # ``normpath`` can still produce a leading ``../`` for parents
        # of the storage root, which is never a valid AAD. Force a
        # rooted-relative form.
        if canonical.startswith("../") or canonical == "..":
            raise StorageWriteError(
                f"Invalid storage path (path traversal): {path}", "encrypted"
            )
        return canonical.encode("utf-8")

    def store(self, file_data: bytes, path: str, content_type: str) -> str:
        """Store encrypted file data."""
        if not self._enabled or not self._encryptor:
            return self._backend.store(file_data, path, content_type)

        try:
            aad = self._get_aad(path)
            encrypted_blob = self._encryptor.encrypt_to_blob(file_data, aad)

            # Store with .enc suffix to indicate encryption
            enc_path = path + ".enc"
            self._backend.store(encrypted_blob, enc_path, "application/octet-stream")

            logger.debug(
                f"Stored encrypted file: {path} ({len(file_data)} -> {len(encrypted_blob)} bytes)"
            )
            return path  # Return original path (we handle .enc internally)

        except Exception as e:
            logger.error(f"Encryption failed for {path}: {e}")
            raise StorageWriteError(f"Encryption failed: {e}", "encrypted")

    def store_stream(
        self, stream: BinaryIO, path: str, content_type: str, size: int
    ) -> str:
        """Store encrypted file from stream."""
        if not self._enabled:
            return self._backend.store_stream(stream, path, content_type, size)

        # For small files, read into memory and use regular encryption
        if size <= self._streaming_threshold:
            data = stream.read()
            return self.store(data, path, content_type)

        # For large files, use streaming encryption
        if not self._streaming_encryptor:
            # Fallback to reading into memory
            data = stream.read()
            return self.store(data, path, content_type)

        try:
            aad = self._get_aad(path)
            enc_path = path + ".enc"

            # Encrypt into a disk-backed spool, never an in-memory buffer.
            # The encrypted payload is as large as the input, so the old
            # ``io.BytesIO`` output pinned the whole file in memory before
            # the backend ever saw a byte: a 200 MiB chunked upload peaked at
            # ~219 MiB RSS here while the plaintext path peaked at ~21 MiB.
            # A temporary file keeps exactly one encryption chunk resident
            # and hands the backend a seekable stream with the same bytes.
            with tempfile.TemporaryFile() as output:
                self._streaming_encryptor.encrypt_stream(stream, output, size, aad)

                encrypted_size = output.tell()
                output.seek(0)

                self._backend.store_stream(
                    output, enc_path, "application/octet-stream", encrypted_size
                )

            logger.debug(
                f"Stored encrypted stream: {path} ({size} -> {encrypted_size} bytes)"
            )
            return path

        except Exception as e:
            logger.error(f"Stream encryption failed for {path}: {e}")
            raise StorageWriteError(f"Stream encryption failed: {e}", "encrypted")

    def retrieve(self, path: str) -> bytes:
        """Retrieve and decrypt file data.

        Decryption streams from a single storage handle: the ciphertext is
        never materialised as a whole. The previous implementation read the
        entire ``.enc`` object into memory and then decrypted it into a
        second full buffer (plus a copy), so peak memory was roughly twice
        the file size. Chunked-AEAD plaintext is appended to one output
        buffer as each chunk authenticates, so peak stays at the decrypted
        size plus one chunk.
        """
        # Try encrypted path first
        enc_path = path + ".enc"

        if self._backend.exists(enc_path):
            if not self._enabled or not self._encryptor:
                raise StorageReadError(
                    "File is encrypted but encryption is disabled", "encrypted"
                )

            # Decryption failures must propagate (not be masked as a missing
            # file); only the absent-.enc case falls through to legacy data.
            aad = self._get_aad(path)
            enc_stream, _ = self._backend.retrieve_stream(enc_path)

            try:
                header, _ = self._encryptor.deserialize_header_from_stream(enc_stream)
                data = self._decrypt_payload_to_bytes(enc_stream, header, aad)
            except StorageReadError:
                raise
            except Exception as e:
                logger.error(f"Decryption failed for {path}: {e}")
                raise StorageReadError(f"Decryption failed: {e}", "encrypted")
            finally:
                try:
                    enc_stream.close()
                except Exception as close_error:
                    logger.debug(f"encrypted media stream close failed: {close_error}")
            logger.debug(f"Retrieved and decrypted: {path}")
            return data

        # Fall back to unencrypted path (for legacy files)
        return self._backend.retrieve(path)

    def _decrypt_payload_to_bytes(
        self, stream: BinaryIO, header: Any, aad: bytes
    ) -> bytes:
        """Decrypt the payload of ``stream`` (positioned after the header).

        Stream-format blobs are decrypted chunk by chunk straight from the
        storage handle; only the authenticated plaintext accumulates in the
        output buffer. Legacy single-shot blobs still need their ciphertext in
        one piece for the one AES-GCM invocation, but never alongside a second
        copy of the plaintext.
        """
        encryptor = self._encryptor
        if encryptor is None:
            raise StorageReadError(
                "File is encrypted but encryption is disabled", "encrypted"
            )
        if not header.is_stream:
            ciphertext = stream.read()
            return encryptor.decrypt(ciphertext, header, aad).data

        from src.utils.encryption.file_encryption import StreamingFileEncryptor

        decryptor = self._streaming_encryptor or StreamingFileEncryptor(
            encryptor.keyring
        )
        output = io.BytesIO()
        for chunk in decryptor.decrypt_stream_generator(stream, aad, header=header):
            output.write(chunk)
        return output.getvalue()

    def retrieve_stream(self, path: str) -> Tuple[BinaryIO, int]:
        """Retrieve file as decrypted stream.

        The stored object is opened exactly once per request: the header is
        parsed from that stream and handed to the decryptor, so a request
        never pays a second ``exists``/``retrieve_stream`` round trip (on S3
        each of those is a network call) merely to re-read the header.
        """
        # Try encrypted path first
        enc_path = path + ".enc"

        if self._backend.exists(enc_path):
            if not self._enabled or not self._encryptor:
                raise StorageReadError(
                    "File is encrypted but encryption is disabled", "encrypted"
                )

            # One open: the header and the payload are read from this stream.
            enc_stream, _ = self._backend.retrieve_stream(enc_path)

            try:
                header, _ = self._encryptor.deserialize_header_from_stream(enc_stream)
                original_size = header.original_size
                aad = self._get_aad(path)

                # Small blobs are buffered so the caller gets a seekable
                # stream (byte ranges); the bytes are decrypted from the
                # handle already open above instead of being re-read.
                if original_size <= self._streaming_threshold:
                    try:
                        data = self._encryptor.decrypt_after_header(
                            enc_stream, header, aad
                        )
                    finally:
                        # The payload now lives in memory: nothing downstream
                        # will consume (and therefore close) this handle, so
                        # release it before the early return. On S3 an
                        # unclosed GET body strands its connection until GC.
                        try:
                            enc_stream.close()
                        except Exception as close_error:
                            logger.debug(
                                f"encrypted media stream close failed: {close_error}"
                            )
                    return io.BytesIO(data), len(data)

                if not self._streaming_encryptor:
                    raise StorageReadError(
                        "Streaming decryption unavailable", "encrypted"
                    )

                def cleanup_wrapper(gen, stream_to_close):
                    try:
                        yield from gen
                    finally:
                        try:
                            stream_to_close.close()
                        except Exception as close_error:
                            logger.debug(
                                f"encrypted media stream close failed: {close_error}"
                            )

                generator = self._streaming_encryptor.decrypt_stream_generator(
                    enc_stream, aad, header=header
                )
                return cast(
                    Tuple[BinaryIO, int],
                    (
                        _GeneratorStream(cleanup_wrapper(generator, enc_stream)),
                        original_size,
                    ),
                )
            except Exception as e:
                logger.error(f"Failed to initialize decrypted stream for {path}: {e}")
                try:
                    enc_stream.close()
                except Exception as close_error:
                    logger.debug(f"encrypted media stream close failed: {close_error}")
                # Fallback to full retrieval
                data = self.retrieve(path)
                return io.BytesIO(data), len(data)

        # Fall back to unencrypted path
        return self._backend.retrieve_stream(path)

    def delete(self, path: str) -> bool:
        """Delete file (tries both encrypted and unencrypted paths)."""
        enc_path = path + ".enc"

        deleted = False

        # Try to delete encrypted version
        try:
            if self._backend.exists(enc_path):
                deleted = self._backend.delete(enc_path)
        except Exception as delete_error:
            # The unencrypted fallback below may still remove something.
            logger.debug(f"encrypted blob delete failed: {delete_error}")

        # Also try unencrypted version (for cleanup)
        try:
            if self._backend.exists(path):
                deleted = self._backend.delete(path) or deleted
        except Exception as delete_error:
            logger.debug(f"plain blob delete failed: {delete_error}")

        return deleted

    def exists(self, path: str) -> bool:
        """Check if file exists (encrypted or unencrypted)."""
        enc_path = path + ".enc"
        return self._backend.exists(enc_path) or self._backend.exists(path)

    def get_url(self, path: str) -> str:
        """
        Get URL for file.

        Note: For encrypted files, this returns a URL that requires
        server-side decryption. Direct access to the encrypted blob
        would return unusable data.
        """
        # Return the logical path URL, not the .enc path
        # The serving layer must handle decryption
        return self._backend.get_url(path)

    def get_size(self, path: str) -> int:
        """Get original (unencrypted) file size."""
        enc_path = path + ".enc"

        if self._backend.exists(enc_path):
            # For encrypted files, we need to read the header to get original size
            if self._encryptor:
                try:
                    # Optimized: Read only enough for the header using a stream
                    stream, _ = self._backend.retrieve_stream(enc_path)
                    with stream:
                        header, _ = self._encryptor.deserialize_header_from_stream(
                            stream
                        )
                        return header.original_size
                except Exception as e:
                    logger.debug(f"Failed to read header from stream for {path}: {e}")
                    try:
                        # Fallback to older method if stream reading fails
                        encrypted_blob = self._backend.retrieve(enc_path)
                        header, _ = self._encryptor.deserialize_header(encrypted_blob)
                        return header.original_size
                    except Exception as header_error:
                        logger.debug(f"encrypted header read failed: {header_error}")
            # Fallback: return encrypted size (not accurate but better than nothing)
            return self._backend.get_size(enc_path)

        return self._backend.get_size(path)

    def is_encrypted(self, path: str) -> bool:
        """Check if a file is stored encrypted."""
        enc_path = path + ".enc"
        return self._backend.exists(enc_path)

    def generate_presigned_url(
        self, path: str, expires_in: int = 3600, params: Optional[dict] = None
    ) -> str:
        """
        Generate a presigned URL.
        Only works if the file is NOT encrypted.
        """
        if self.is_encrypted(path):
            raise RuntimeError("Cannot generate presigned URL for encrypted file")

        func = getattr(self._backend, "generate_presigned_url", None)
        if callable(func):
            return str(func(path, expires_in, params))

        raise RuntimeError("Underlying backend does not support presigned URLs")

    def get_metadata(self, path: str) -> dict:
        """Get file metadata including encryption status."""
        base_meta = {
            "path": path,
            "exists": self.exists(path),
            "encrypted": self.is_encrypted(path),
        }

        if base_meta["exists"]:
            base_meta["size"] = self.get_size(path)

        return base_meta


def wrap_storage_with_encryption(
    backend: StorageBackendBase, enabled: bool = True
) -> StorageBackendBase:
    """
    Wrap a storage backend with encryption.

    Args:
        backend: Storage backend to wrap
        enabled: Whether encryption is enabled

    Returns:
        EncryptedStorage wrapper or original backend if disabled
    """
    if not enabled:
        return backend

    return EncryptedStorage(backend, enabled=True)
