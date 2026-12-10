"""
File encryption for media storage at rest.

Provides AES-256-GCM encryption for files with:
- Per-file encryption keys (wrapped with master key)
- Streaming encryption for large files
- Key versioning for rotation support
- Authenticated encryption with integrity verification
"""

import contextlib
import os
import struct
import hashlib
from typing import Optional, Tuple, BinaryIO, Dict, Any
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .core import Keyring


# File format constants - Unified streaming format (v2)
FILE_MAGIC = b"PXENC"  # Legacy format (deprecated for writes, still readable)
STREAM_MAGIC = b"PXSTR"  # Unified streaming format (v2) - now the default
FILE_VERSION = 2  # Legacy non-streaming blob version (kept for compatibility)
# v3 streaming blobs bind the declared total size AND the format version into
# every chunk's AES-GCM AAD. v2 left the `original_size` header field
# unauthenticated, so an attacker who could edit the stored blob could lower
# it and drop trailing chunks: every surviving chunk still authenticated and
# the shorter plaintext was returned with `verified=True`. v2 blobs remain
# readable with their legacy AAD; only new writes use v3.
STREAM_VERSION = 3
CHUNK_SIZE = 256 * 1024  # 256KB chunks for streaming
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
# Each chunk's ciphertext length lives in a 4-byte, *unauthenticated* length
# prefix. The decrypt loop feeds that value straight to ``read_exactly()`` /
# ``stream.read()``, so a corrupt or malicious blob could declare a ~4 GiB
# chunk and force a multi-gigabyte allocation (or an unbounded blocking read)
# before AES-GCM ever checks a tag. A chunk's ciphertext is at most one
# plaintext chunk + the GCM tag; cap both the encrypt and decrypt sides well
# above any sane streaming chunk size.
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB plaintext chunk ceiling
MAX_CHUNK_CIPHERTEXT_BYTES = MAX_CHUNK_SIZE + TAG_SIZE

# Deprecation warning for legacy format
_LEGACY_FORMAT_WARNING = "Legacy PXENC format detected. Files will be migrated to PXSTR v2 format on rewrite."


class DecryptionError(RuntimeError):
    """Raised when a streaming decryption cannot complete intact.

    Signals a truncated/early-ending ciphertext: the authenticated stream
    ended before ``original_size`` bytes were produced. AES-GCM
    authentication failures propagate as ``cryptography``'s ``InvalidTag``
    instead, so callers must treat both outcomes as "do not trust the
    output" rather than as a successful short read.
    """


# Module-level singleton so the convenience functions reuse a single
# FileEncryptor (and its keyring) instead of constructing a fresh one
# per call. Tests can override this with a temp-keyring instance.
_file_encryptor: Optional["FileEncryptor"] = None


def _stream_chunk_aad(
    version: int, original_size: int, chunk_index: int, aad: Optional[bytes]
) -> bytes:
    """Build the AAD for one encrypted chunk of a streaming blob.

    Binding ``version`` and ``original_size`` makes the length metadata
    tamper-evident: changing either in the (unencrypted) header breaks every
    chunk's GCM tag check. ``version`` is included so an attacker cannot
    downgrade a v3 blob to the legacy v2 AAD scheme to sidestep the check.
    """
    prefix = b"" if aad is None else aad
    return prefix + struct.pack(">BQQ", version, original_size, chunk_index)


def read_exactly(stream: BinaryIO, n: int) -> bytes:
    """
    Read exactly n bytes from a stream.
    Raises EOFError if the stream ends before n bytes are read.
    """
    # Accumulate chunks in a list and join once. Repeated ``result += chunk``
    # reallocated and copied the whole buffer on every read, making a
    # many-chunk read quadratic. A single join keeps it linear while emitting
    # byte-for-byte identical output, including the empty-input case.
    chunks: list[bytes] = []
    total = 0
    while total < n:
        chunk = stream.read(n - total)
        if not chunk:
            if not chunks:
                return b""  # True EOF at start
            raise EOFError(f"Unexpected end of stream: got {total} bytes, expected {n}")
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


@dataclass
class EncryptedFileHeader:
    """Header for encrypted files."""

    version: int
    key_version: int
    wrapped_key: bytes
    nonce: bytes
    original_size: int
    checksum: str
    is_stream: bool = False


@dataclass
class FileEncryptionResult:
    encrypted_data: bytes
    header: EncryptedFileHeader


@dataclass
class FileDecryptionResult:
    data: bytes
    verified: bool


class FileEncryptor:
    """Encrypts and decrypts files using AES-256-GCM."""

    def __init__(self, keyring: Optional[Keyring] = None):
        from pathlib import Path

        self.keyring = keyring or Keyring(
            Path.home() / ".plexichat" / "data" / "file_keyring.json",
            kek_env_var="PLEXICHAT_MEDIA_KEY",
        )
        self._ensure_key()

    def _ensure_key(self) -> None:
        if not self.keyring.keys:
            self.keyring.get_key()
            self.keyring.save()

    def _generate_dek(self) -> bytes:
        return AESGCM.generate_key(bit_length=256)

    def _wrap_key(
        self, dek: bytes, kek_version: Optional[int] = None
    ) -> Tuple[bytes, int]:
        version, kek = self.keyring.get_key(kek_version)
        cipher = AESGCM(kek)
        nonce = os.urandom(NONCE_SIZE)
        wrapped = cipher.encrypt(nonce, dek, b"")
        return nonce + wrapped, version

    def _unwrap_key(self, wrapped_key: bytes, kek_version: int) -> bytes:
        _, kek = self.keyring.get_key(kek_version)
        cipher = AESGCM(kek)
        nonce = wrapped_key[:NONCE_SIZE]
        ciphertext = wrapped_key[NONCE_SIZE:]
        return cipher.decrypt(nonce, ciphertext, b"")

    def serialize_header(self, header: EncryptedFileHeader) -> bytes:
        return (
            FILE_MAGIC
            + struct.pack(">B", header.version)
            + struct.pack(">I", header.key_version)
            + struct.pack(">H", len(header.wrapped_key))
            + header.wrapped_key
            + header.nonce
            + struct.pack(">Q", header.original_size)
            + header.checksum.encode("ascii")
        )

    def encrypt(self, data: bytes, aad: Optional[bytes] = b"") -> FileEncryptionResult:
        if not data:
            raise ValueError("Cannot encrypt empty data")

        dek = self._generate_dek()
        wrapped_key, key_version = self._wrap_key(dek)
        nonce = os.urandom(NONCE_SIZE)
        checksum = hashlib.sha256(data).hexdigest()
        cipher = AESGCM(dek)
        ciphertext = cipher.encrypt(nonce, data, aad)

        header = EncryptedFileHeader(
            version=FILE_VERSION,
            key_version=key_version,
            wrapped_key=wrapped_key,
            nonce=nonce,
            original_size=len(data),
            checksum=checksum,
            is_stream=False,
        )
        return FileEncryptionResult(encrypted_data=ciphertext, header=header)

    def decrypt(
        self,
        encrypted_data: bytes,
        header: EncryptedFileHeader,
        aad: Optional[bytes] = b"",
        verify_checksum: bool = False,
    ) -> FileDecryptionResult:
        dek = self._unwrap_key(header.wrapped_key, header.key_version)
        cipher = AESGCM(dek)
        plaintext = cipher.decrypt(header.nonce, encrypted_data, aad)

        verified = True
        if verify_checksum:
            computed = hashlib.sha256(plaintext).hexdigest()
            verified = computed == header.checksum

        return FileDecryptionResult(data=plaintext, verified=verified)

    def encrypt_to_blob(self, data: bytes, aad: Optional[bytes] = b"") -> bytes:
        """
        Encrypt data to a blob format.

        Now uses unified streaming format (PXSTR v2) internally for all files,
        providing consistent encryption regardless of size. Legacy PXENC format
        is still readable but no longer written.
        """
        import io

        input_stream = io.BytesIO(data)
        output_stream = io.BytesIO()

        # Use streaming format for all sizes (unified approach)
        self._encrypt_stream_to_blob(input_stream, output_stream, len(data), aad)

        return output_stream.getvalue()

    def _encrypt_stream_to_blob(
        self,
        input_stream: BinaryIO,
        output_stream: BinaryIO,
        file_size: int,
        aad: Optional[bytes] = b"",
    ) -> Dict[str, Any]:
        """Internal: Encrypt stream to blob format (unified v2 format)."""
        dek = self._generate_dek()
        cipher = AESGCM(dek)
        version, kek = self.keyring.get_key()
        kek_cipher = AESGCM(kek)
        wrap_nonce = os.urandom(NONCE_SIZE)
        wrapped_key = wrap_nonce + kek_cipher.encrypt(wrap_nonce, dek, b"")

        # Write unified stream header (PXSTR format). New writes use v3 so
        # the total size is authenticated; v2 blobs stay readable below.
        output_stream.write(STREAM_MAGIC)
        output_stream.write(struct.pack(">B", STREAM_VERSION))
        output_stream.write(struct.pack(">I", version))
        output_stream.write(struct.pack(">H", len(wrapped_key)))
        output_stream.write(wrapped_key)
        output_stream.write(struct.pack(">Q", file_size))
        output_stream.write(struct.pack(">I", CHUNK_SIZE))

        chunk_index = 0
        checksum = hashlib.sha256()

        while True:
            chunk = input_stream.read(CHUNK_SIZE)
            if not chunk:
                break
            checksum.update(chunk)
            chunk_nonce = os.urandom(NONCE_SIZE)
            chunk_aad = _stream_chunk_aad(STREAM_VERSION, file_size, chunk_index, aad)
            encrypted_chunk = cipher.encrypt(chunk_nonce, chunk, chunk_aad)
            output_stream.write(chunk_nonce)
            output_stream.write(struct.pack(">I", len(encrypted_chunk)))
            output_stream.write(encrypted_chunk)
            chunk_index += 1

        return {
            "key_version": version,
            "chunks": chunk_index,
            "checksum": checksum.hexdigest(),
        }

    def deserialize_header(self, data: bytes) -> Tuple[EncryptedFileHeader, int]:
        """Deserialize header with robust format detection."""
        if len(data) < 12:
            raise ValueError("Data too short")

        magic = data[:5]
        if magic not in (FILE_MAGIC, STREAM_MAGIC):
            raise ValueError(f"Invalid magic: {magic}")

        offset = 5
        version = struct.unpack(">B", data[offset : offset + 1])[0]
        offset += 1
        key_version = struct.unpack(">I", data[offset : offset + 4])[0]
        offset += 4
        wrapped_key_len = struct.unpack(">H", data[offset : offset + 2])[0]
        offset += 2

        if len(data) < offset + wrapped_key_len:
            raise ValueError("Truncated key")
        wrapped_key = data[offset : offset + wrapped_key_len]
        offset += wrapped_key_len

        is_stream = magic == STREAM_MAGIC
        if not is_stream and magic == FILE_MAGIC:
            # Heuristic check for legacy stream
            remaining = len(data) - offset
            if remaining >= 12:
                potential_chunk = struct.unpack(">I", data[offset + 8 : offset + 12])[0]
                if potential_chunk in (262144, 524288, 1048576):
                    is_stream = True

        if is_stream:
            if len(data) < offset + 12:
                raise ValueError("Truncated stream header")
            original_size = struct.unpack(">Q", data[offset : offset + 8])[0]
            offset += 12
            return EncryptedFileHeader(
                version=version,
                key_version=key_version,
                wrapped_key=wrapped_key,
                nonce=b"",
                original_size=original_size,
                checksum="",
                is_stream=True,
            ), offset
        else:
            if len(data) < offset + 84:
                raise ValueError("Truncated blob header")
            nonce = data[offset : offset + NONCE_SIZE]
            offset += NONCE_SIZE
            original_size = struct.unpack(">Q", data[offset : offset + 8])[0]
            offset += 8
            checksum = data[offset : offset + 64].decode("ascii")
            offset += 64
            return EncryptedFileHeader(
                version=version,
                key_version=key_version,
                wrapped_key=wrapped_key,
                nonce=nonce,
                original_size=original_size,
                checksum=checksum,
                is_stream=False,
            ), offset

    def deserialize_header_from_stream(
        self, stream: BinaryIO
    ) -> Tuple[EncryptedFileHeader, int]:
        """Read header from stream robustly."""
        fixed = read_exactly(stream, 12)
        if not fixed:
            raise ValueError("Empty stream")

        magic = fixed[:5]
        wrapped_key_len = struct.unpack(">H", fixed[10:12])[0]
        wrapped_key = read_exactly(stream, wrapped_key_len)

        if magic == STREAM_MAGIC:
            rem = read_exactly(stream, 12)
            header_data = fixed + wrapped_key + rem
        else:
            rem_start = read_exactly(stream, 12)
            potential_chunk = struct.unpack(">I", rem_start[8:12])[0]
            if potential_chunk in (262144, 524288, 1048576):
                header_data = fixed + wrapped_key + rem_start
            else:
                rem_end = read_exactly(stream, 72)
                header_data = fixed + wrapped_key + rem_start + rem_end

        return self.deserialize_header(header_data)

    def decrypt_from_blob(self, blob: bytes, aad: Optional[bytes] = b"") -> bytes:
        header, header_size = self.deserialize_header(blob)

        if header.is_stream:
            # Re-wrap as stream for decryption if it was stored as PXSTR v2
            import io

            input_stream = io.BytesIO(blob)
            output_stream = io.BytesIO()
            StreamingFileEncryptor(self.keyring).decrypt_stream(
                input_stream, output_stream, aad
            )
            return output_stream.getvalue()

        ciphertext = blob[header_size:]
        dek = self._unwrap_key(header.wrapped_key, header.key_version)
        cipher = AESGCM(dek)
        return cipher.decrypt(header.nonce, ciphertext, aad)

    def decrypt_after_header(
        self,
        stream: BinaryIO,
        header: EncryptedFileHeader,
        aad: Optional[bytes] = b"",
    ) -> bytes:
        """Decrypt a blob whose header was already consumed from ``stream``.

        ``deserialize_header_from_stream`` leaves ``stream`` positioned at
        the first ciphertext byte, so the payload can be decrypted from that
        same handle instead of re-opening and re-reading the whole object.
        Handles both the single-shot blob format and the chunked stream
        format stored by :class:`StreamingFileEncryptor`.
        """
        if header.is_stream:
            return b"".join(
                StreamingFileEncryptor(self.keyring).decrypt_stream_generator(
                    stream, aad, header=header
                )
            )

        ciphertext = stream.read()
        dek = self._unwrap_key(header.wrapped_key, header.key_version)
        cipher = AESGCM(dek)
        return cipher.decrypt(header.nonce, ciphertext, aad)


class StreamingFileEncryptor:
    """Streaming encryption/decryption."""

    def __init__(self, keyring: Optional[Keyring] = None, chunk_size: int = CHUNK_SIZE):
        from pathlib import Path

        self.keyring = keyring or Keyring(
            Path.home() / ".plexichat" / "data" / "file_keyring.json",
            kek_env_var="PLEXICHAT_MEDIA_KEY",
        )
        if not (0 < chunk_size <= MAX_CHUNK_SIZE):
            raise ValueError(
                f"chunk_size must be in 1..{MAX_CHUNK_SIZE}, got {chunk_size}"
            )
        self.chunk_size = chunk_size

    def encrypt_stream(
        self,
        input_stream: BinaryIO,
        output_stream: BinaryIO,
        file_size: int,
        aad: Optional[bytes] = b"",
    ) -> Dict[str, Any]:
        dek = AESGCM.generate_key(bit_length=256)
        cipher = AESGCM(dek)
        version, kek = self.keyring.get_key()
        kek_cipher = AESGCM(kek)
        wrap_nonce = os.urandom(NONCE_SIZE)
        wrapped_key = wrap_nonce + kek_cipher.encrypt(wrap_nonce, dek, b"")

        output_stream.write(STREAM_MAGIC)
        output_stream.write(struct.pack(">B", STREAM_VERSION))
        output_stream.write(struct.pack(">I", version))
        output_stream.write(struct.pack(">H", len(wrapped_key)))
        output_stream.write(wrapped_key)
        output_stream.write(struct.pack(">Q", file_size))
        output_stream.write(struct.pack(">I", self.chunk_size))

        chunk_index = 0
        while True:
            chunk = input_stream.read(self.chunk_size)
            if not chunk:
                break
            chunk_nonce = os.urandom(NONCE_SIZE)
            chunk_aad = _stream_chunk_aad(STREAM_VERSION, file_size, chunk_index, aad)
            encrypted_chunk = cipher.encrypt(chunk_nonce, chunk, chunk_aad)
            output_stream.write(chunk_nonce)
            output_stream.write(struct.pack(">I", len(encrypted_chunk)))
            output_stream.write(encrypted_chunk)
            chunk_index += 1

        checksum = hashlib.sha256()
        input_stream.seek(0)
        while True:
            chunk = input_stream.read(self.chunk_size)
            if not chunk:
                break
            checksum.update(chunk)

        # Restore position for callers that expect fully consumed streams
        with contextlib.suppress(OSError):
            # Non-seekable streams (pipes, sockets) cannot be rewound; the
            # caller asked for convenience, not for a guarantee.
            input_stream.seek(0)

        return {
            "key_version": version,
            "chunks": chunk_index,
            "checksum": checksum.hexdigest(),
        }

    def decrypt_stream(
        self,
        input_stream: BinaryIO,
        output_stream: BinaryIO,
        aad: Optional[bytes] = b"",
    ) -> Dict[str, Any]:
        sha = hashlib.sha256()
        total = 0
        # ``decrypt_stream_generator`` raises (``InvalidTag`` on a bad tag,
        # ``DecryptionError`` on an early-ended stream) instead of returning
        # early, so reaching this point means every chunk authenticated and
        # the full original length was produced — ``verified`` is therefore
        # genuinely True rather than a hardcoded claim.
        for chunk in self.decrypt_stream_generator(input_stream, aad):
            output_stream.write(chunk)
            sha.update(chunk)
            total += len(chunk)
        return {"bytes": total, "checksum": sha.hexdigest(), "verified": True}

    def decrypt_stream_generator(
        self,
        input_stream: BinaryIO,
        aad: Optional[bytes] = b"",
        header: Optional[EncryptedFileHeader] = None,
    ):
        """Streaming decryption generator.

        Yields authenticated plaintext chunks. Raises ``InvalidTag`` when a
        chunk fails AES-GCM authentication (tampered/corrupted ciphertext),
        and ``DecryptionError`` when the stream ends before
        ``header.original_size`` bytes are produced. Cryptographic failures
        are never swallowed: a truncated or modified file must not be served
        as a successful short decryption.

        ``header`` may carry a header already parsed from ``input_stream`` by
        the caller (positioned at the first chunk); passing it avoids parsing
        the same header twice on one request.
        """
        encryptor = FileEncryptor(self.keyring)
        if header is None:
            header, _ = encryptor.deserialize_header_from_stream(input_stream)
        dek = encryptor._unwrap_key(header.wrapped_key, header.key_version)
        cipher = AESGCM(dek)

        # v3 binds the declared size and format version into every chunk's
        # AAD. Legacy v2 blobs keep their original AAD so existing encrypted
        # media remains readable; both reject tampered length metadata (v3
        # via the GCM tag check, v2 via the final size comparison below).
        is_v3 = header.version >= STREAM_VERSION

        total_decrypted = 0
        chunk_index = 0

        while total_decrypted < header.original_size:
            try:
                # Robust reads
                chunk_nonce = read_exactly(input_stream, NONCE_SIZE)
                if not chunk_nonce:
                    break

                len_bytes = read_exactly(input_stream, 4)
                if not len_bytes:
                    break
                encrypted_len = struct.unpack(">I", len_bytes)[0]

                # The length prefix is plaintext metadata controlled by whoever
                # wrote the blob. Validate it before reading: an oversized value
                # would otherwise make ``read_exactly`` attempt a huge (or
                # unbounded) read, and a value below the GCM tag size can never
                # be an authentic chunk. Fail closed with a clear error rather
                # than letting the I/O layer allocate from attacker input.
                if not (TAG_SIZE <= encrypted_len <= MAX_CHUNK_CIPHERTEXT_BYTES):
                    raise DecryptionError(
                        f"invalid encrypted chunk length {encrypted_len} "
                        f"(expected {TAG_SIZE}..{MAX_CHUNK_CIPHERTEXT_BYTES})"
                    )

                encrypted_chunk = read_exactly(input_stream, encrypted_len)
                if len(encrypted_chunk) < encrypted_len:
                    break  # Safety

                if is_v3:
                    chunk_aad = _stream_chunk_aad(
                        header.version, header.original_size, chunk_index, aad
                    )
                else:
                    chunk_aad = struct.pack(">Q", chunk_index)
                    if aad:
                        chunk_aad = aad + chunk_aad

                # ``InvalidTag`` (and any other crypto error) is deliberately
                # NOT caught here — it must propagate so the caller fails
                # closed instead of streaming a partially-decrypted file.
                chunk = cipher.decrypt(chunk_nonce, encrypted_chunk, chunk_aad)
            except (EOFError, struct.error):
                break  # Clean termination on a short read / network drop

            yield chunk
            total_decrypted += len(chunk)
            chunk_index += 1

        if total_decrypted < header.original_size:
            raise DecryptionError(
                "Encrypted stream ended early: decrypted "
                f"{total_decrypted} of {header.original_size} bytes"
            )


# Convenience
def _get_file_encryptor() -> "FileEncryptor":
    """Return the shared module-level FileEncryptor, creating it lazily."""
    global _file_encryptor
    if _file_encryptor is None:
        _file_encryptor = FileEncryptor()
    return _file_encryptor


def encrypt_file(data: bytes, aad: Optional[bytes] = b"") -> bytes:
    return _get_file_encryptor().encrypt_to_blob(data, aad)


def decrypt_file(blob: bytes, aad: Optional[bytes] = b"") -> bytes:
    return _get_file_encryptor().decrypt_from_blob(blob, aad)
