# pyright: reportAttributeAccessIssue=false
"""
Upload pipeline (upload_file, upload_stream, _do_upload, upload_attachment) mixed into MediaManager.

All optimisation work from prior commits is preserved:
- Small files (≤8 MB) read directly into memory, avoiding disk I/O.
- Thumbnails deferred to fire-and-forget background thread.
- Malware scan runs in parallel with compression + metadata.
- Exact-hash duplicate check is inline (fast); pHash similarity is background-only.
- Rate-limit update is fire-and-forget.
"""

import os
import hashlib
import json
import tempfile
import logging
from typing import Optional, BinaryIO, Tuple

from .models import MediaType, ScanStatus, UploadResult, AttachmentData
from .exceptions import (
    FileUploadError,
    FileSizeError,
    FileTypeError,
    ImageProcessingError,
    StorageQuotaExceededError,
)
from src.core.security.hardening import bounded_int

# This module logs through a plain ``logging.getLogger(__name__)`` logger, not
# ``AppLogger``, so it never receives the on-disk ``SanitizingFilter``. Caller-
# supplied fields such as ``filename`` (and a declared ``content_type``) are
# untrusted: ``_sanitize_filename`` only drops C0/DEL, leaving U+0085 (NEL),
# U+2028/U+2029 and the bidi controls intact. Those are line breaks / invisible
# direction changes for log shippers, terminals and the admin log viewer, so a
# single crafted upload could forge extra entries in the captured disk/SIEM log
# (CWE-117). Install the same sink-level guard ``AppLogger`` uses so every log
# line from this module -- including messages built from exception text -- is
# neutralised. The guard escapes control characters visibly rather than
# dropping them, so legitimate audit content stays readable.
from src.utils.common_utils.utils.logger.core import SanitizingFilter

from .security.validation import (
    ACTIVE_MARKUP_SCAN_LIMIT,
    BLOCKED_EXTENSIONS,
    BLOCKED_MIME_TYPES,
    contains_active_markup,
    get_validator,
    is_browser_renderable,
)

logger = logging.getLogger(__name__)
logger.addFilter(SanitizingFilter())

# Read size for spooling an upload stream. 1 MiB amortises the per-chunk
# Python + syscall overhead that dominated the hot path with the old 64 KiB
# reads: spooling 64 MiB ran at ~197 MB/s with 64 KiB reads and ~363 MB/s with
# 1 MiB reads (and 8 MiB into memory at ~209 MB/s vs ~505 MB/s). Peak extra
# memory is one bounded chunk, negligible next to the in-memory upload
# threshold, and 4 MiB reads measured no faster than 1 MiB.
STREAM_READ_CHUNK_SIZE = 1024 * 1024


def _has_blocked_extension(filename: str) -> bool:
    """True when any suffix of an untrusted filename is on the blocklist.

    A bare ``os.path.splitext(filename)[1]`` only sees the final suffix, so a
    caller could hide a dangerous one from the executable allow-list with:

    * a trailing dot/space (``loader.exe.``) - Windows strips these when it
      opens the file, and the serve path's header sanitizer strips them too;
    * an NTFS alternate-data-stream tail (``loader.exe::$DATA``);
    * a second, harmless-looking extension (``loader.exe.png``).

    Normalise those forms and check *every* suffix, failing closed on anything
    that resolves to a blocked executable/script type.
    """
    normalised = str(filename or "").lower().rstrip(". \t\r\n")
    # Windows collapses ``name.ext::$DATA`` (and other ADS suffixes) to the
    # underlying file name; do the same before inspecting the extensions.
    normalised = normalised.split(":", 1)[0].rstrip(". \t\r\n")
    suffixes = normalised.split(".")[1:]
    return any(("." + suffix) in BLOCKED_EXTENSIONS for suffix in suffixes)


class _UploadMixin:
    """Upload pipeline methods mixed into MediaManager."""

    def _reserve_storage_quota(self, user_id: int, size: int):
        quota = getattr(self, "_storage_quota", None)
        if quota is None:
            return None
        return quota.reserve(user_id, size)

    def _release_storage_quota(self, token) -> None:
        if not token:
            return
        quota = getattr(self, "_storage_quota", None)
        if quota is not None:
            quota.release(token)

    # ── stream I/O helpers ────────────────────────────────────────────────────

    def _read_stream_to_temp(
        self, stream: BinaryIO, max_bytes: Optional[int] = None
    ) -> Tuple[str, int, str, bytes]:
        """Spool a stream to a temp file.

        ``max_bytes`` bounds the total bytes written so an unknown/untrusted
        stream length cannot exhaust disk before size validation runs.
        """
        temp_file = tempfile.NamedTemporaryFile(delete=False)
        try:
            bytes_read = 0
            hasher = hashlib.sha256()
            header = b""
            while True:
                chunk = stream.read(STREAM_READ_CHUNK_SIZE)
                if not chunk:
                    break
                if not header:
                    header = chunk[:64]
                bytes_read += len(chunk)
                if max_bytes is not None and bytes_read > max_bytes:
                    raise FileSizeError(
                        f"Stream exceeds maximum of {max_bytes} bytes",
                        max_bytes,
                        bytes_read,
                    )
                temp_file.write(chunk)
                hasher.update(chunk)
            temp_file.flush()
            temp_file.close()
            return temp_file.name, bytes_read, hasher.hexdigest(), header
        except Exception:
            # Ensure the unmanaged temp file is removed on any failure so a
            # failed/aborted stream does not leak orphaned files on disk.
            try:
                temp_file.close()
            except Exception as close_error:
                logger.debug(f"upload temp file close failed: {close_error}")
            try:
                os.unlink(temp_file.name)
            except OSError:
                pass
            raise

    def _read_stream_to_memory(
        self, stream: BinaryIO, max_bytes: int
    ) -> Tuple[bytes, int, str, bytes]:
        """Read stream into memory (no temp file), computing hash inline."""
        chunks = []
        bytes_read = 0
        hasher = hashlib.sha256()
        header = b""
        while True:
            chunk = stream.read(STREAM_READ_CHUNK_SIZE)
            if not chunk:
                break
            if not header:
                header = chunk[:64]
            hasher.update(chunk)
            bytes_read += len(chunk)
            if bytes_read > max_bytes:
                raise FileSizeError(
                    f"File exceeds in-memory limit of {max_bytes} bytes",
                    max_bytes,
                    bytes_read,
                )
            chunks.append(chunk)
        file_data = b"".join(chunks)
        return file_data, bytes_read, hasher.hexdigest(), header

    # ── security validation helper ────────────────────────────────────────────

    def _run_security_validation(
        self, file_data: bytes, filename: str, content_type: str
    ) -> None:
        """Run the FileValidator pipeline (executable/MIME checks, magic bytes,
        SVG/XML sanitization) on an in-memory payload.

        SECURITY: this wiring is mandatory — the SVG allow-list sanitizer was
        previously dead code, so enabling ``image/svg+xml`` in config would
        have allowed stored XSS.
        """
        valid, error, _ = get_validator().validate_file(
            file_data, filename, content_type
        )
        if not valid:
            raise FileTypeError(
                error or "File failed security validation",
                content_type,
                ["File content rejected by the media security scanner"],
            )

    def _validate_svg_preview(self, temp_path: str) -> None:
        """Sanitize a streamed XML/SVG payload using its leading bytes."""
        try:
            with open(temp_path, "rb") as f:
                preview = f.read(4 * 1024 * 1024)
            ok, reason = get_validator()._sanitize_svg(preview)
        except Exception as e:
            logger.warning(f"SVG preview validation failed: {e}")
            ok, reason = False, "sanitize_error"
        if not ok:
            raise FileTypeError(
                "Unsafe content detected in SVG file",
                "image/svg+xml",
                [f"Rejected by sanitizer: {reason}"],
            )

    # ── upload_file (bytes) ───────────────────────────────────────────────────

    def upload_file(
        self,
        user_id: int,
        file_data: bytes,
        filename: str,
        content_type: Optional[str] = None,
    ) -> UploadResult:
        """Upload a file from bytes."""
        filename = self._sanitize_filename(filename)
        if not content_type:
            # SEC-232: never derive the served MIME type from the client's
            # filename extension. Fail closed to the opaque fallback; the
            # upload pipeline below resolves the real type from magic bytes.
            content_type = "application/octet-stream"

        media_type = self._detect_media_type(content_type)
        file_size = len(file_data)

        self._validate_content_type(content_type, media_type)
        self._validate_file_size(file_size, media_type)
        self._check_rate_limit(user_id, file_size)

        quota_token = self._reserve_storage_quota(user_id, file_size)
        try:
            result = self._do_upload(
                user_id=user_id,
                file_data=file_data,
                filename=filename,
                content_type=content_type,
                media_type=media_type,
            )
        finally:
            self._release_storage_quota(quota_token)
        return result

    # ── _do_upload (internal bytes path) ───────────────────────────────────────

    def _do_upload(
        self,
        user_id: int,
        file_data: bytes,
        filename: str,
        content_type: Optional[str] = None,
        media_type: Optional[MediaType] = None,
    ) -> UploadResult:
        if not content_type:
            content_type = "application/octet-stream"

        detected_type = self._detect_content_type(file_data, content_type)
        generic_types = ["application/octet-stream", "text/plain", "application/binary"]
        if not content_type or content_type.lower() in generic_types:
            content_type = detected_type
            media_type = self._detect_media_type(content_type)
        elif detected_type != content_type:
            logger.info(f"Mismatch: claimed {content_type}, detected {detected_type}")

        if not media_type:
            media_type = self._detect_media_type(content_type)
        file_size = len(file_data)

        # SECURITY: the declared type may map to a looser bucket than the type
        # actually detected from the magic bytes. For example ``text/plain``
        # is classified as a document (25 MB limit) but a PNG carrying that
        # declaration is re-labelled ``image/png`` above (10 MB limit). The
        # caller validated size/allow-list against the *declared* type, so
        # re-check here with the resolved type; otherwise mislabelling lets a
        # client pick whichever per-type limit is largest.
        self._validate_content_type(content_type, media_type)
        self._validate_file_size(file_size, media_type)

        # Blocked extensions: inspect every suffix, not just the final one,
        # so trailing dots/ADS tails and double extensions cannot hide a
        # dangerous type from this gate.
        if _has_blocked_extension(filename):
            raise FileTypeError(
                "File type not allowed: executable or script extension",
                content_type,
                ["Executable and script files are blocked for security"],
            )

        # Blocked MIME types
        if content_type and content_type.lower() in BLOCKED_MIME_TYPES:
            raise FileTypeError(
                f"Content type not allowed: {content_type}",
                content_type,
                ["This content type is blocked for security"],
            )

        # Magic-byte validation
        if not self._validate_magic_bytes(file_data, content_type):
            logger.warning(
                f"Magic byte validation failed for {filename} (claimed: {content_type})"
            )
            raise FileTypeError(
                f"File content does not match declared type: {content_type}",
                content_type,
                ["File signature mismatch - content does not match declared MIME type"],
            )

        # Full security validation (executable/MIME checks + SVG/XML sanitizer)
        self._run_security_validation(
            file_data, filename, content_type or "application/octet-stream"
        )

        # Compute checksum early for fast dedup
        checksum_raw = self._compute_checksum(file_data)

        # Fast inline dedup (exact-hash only — no O(n) pHash scans)
        dedup_result = None
        if self._dedup_manager:
            try:
                # 1. Check user blocked (1 query)
                is_blocked_user, block_reason = self._dedup_manager.is_user_blocked(
                    user_id
                )
                if is_blocked_user:
                    raise FileUploadError(
                        f"User blocked from uploads: {block_reason}", filename
                    )
                # 2. Check exact SHA256 block (1 query, no pHash scan)
                is_blocked_sha, sha_reason = self._dedup_manager.is_blocked(
                    checksum_raw, phash_value=None
                )
                if is_blocked_sha:
                    raise FileUploadError(
                        f"This content has been blocked: {sha_reason}", filename
                    )
                # 3. Check exact SHA256 duplicate (1 query)
                dedup_result = self._dedup_manager._check_exact_hash(checksum_raw)
            except FileUploadError:
                raise
            except Exception as e:
                logger.warning(f"Fast dedup check failed: {e}")

        # Compression (submitted to threadpool to avoid blocking the request thread)
        compression_future = None
        if self._compression_manager and self._compression_manager.is_enabled():
            compression_future = self._executor.submit(
                self._compression_manager.compress, file_data, content_type
            )

        # Collect compression result
        compressed_data = file_data
        compression_applied = False
        if compression_future is not None:
            try:
                compression_result = compression_future.result()
                if compression_result.success and compression_result.data:
                    if compression_result.compressed_size < file_size:
                        compressed_data = compression_result.data
                        compression_applied = True
                        logger.debug(
                            f"Compression applied: {file_size} -> "
                            f"{compression_result.compressed_size} bytes "
                            f"({compression_result.savings_percent:.1f}% saved)"
                        )
                        if compression_result.format:
                            content_type = compression_result.format
            except Exception as e:
                logger.warning(f"Compression failed, using original: {e}")

        final_data = compressed_data
        final_size = len(final_data)

        # Storage
        storage, storage_backend = self._get_storage_for_file(content_type, final_size)
        storage_path = self._generate_storage_path(filename, media_type, content_type)
        # PERF-148: when compression did not replace the bytes,
        # ``final_data`` is the same payload already hashed above for the
        # dedupe/identity check. Reuse that digest instead of hashing the
        # identical bytes a second time in this request.
        checksum = (
            self._compute_checksum(final_data) if compression_applied else checksum_raw
        )
        storage.store(final_data, storage_path, content_type)

        file_id = self._generate_id()
        now = self._get_timestamp()

        # Metadata extraction
        assert media_type is not None, (
            "media_type must be resolved before metadata extraction"
        )
        assert content_type is not None, (
            "content_type must be resolved before metadata extraction"
        )
        metadata = self._extract_metadata(file_data, filename, media_type, content_type)

        metadata_json = json.dumps(metadata) if metadata else None

        # Store file with scan_status=PENDING — scan runs in background
        self._db.execute(
            """INSERT INTO media_files
               (id, filename, original_filename, content_type, size, media_type,
                storage_backend, storage_path, checksum, uploaded_by, uploaded_at,
                metadata, scan_status, scan_result, deleted)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
            (
                file_id,
                os.path.basename(storage_path),
                filename,
                content_type,
                final_size,
                (media_type.value if media_type else ""),
                storage_backend,
                storage_path,
                checksum,
                user_id,
                now,
                metadata_json,
                ScanStatus.PENDING.value,
                None,
            ),
        )

        # Prime the bounded identity-metadata cache so the immediate post-upload
        # access check (and later reads of this file in the same request) do
        # not re-query media_files for id/uploaded_by/checksum.
        self._prime_file_meta(
            file_id, os.path.basename(storage_path), user_id, checksum
        )

        # Background malware scan — fire-and-forget
        self._executor.submit(self._background_scan, file_id, file_data, user_id)

        # Background dedup registration (fire-and-forget)
        if dedup_result and self._dedup_manager is not None:

            def _register_bg() -> None:
                try:
                    self._dedup_manager.register_file(
                        hash_value=checksum,
                        file_size=final_size,
                        content_type=content_type,
                        storage_path=storage_path,
                        storage_backend=storage_backend,
                        timestamp=now,
                        phash_value=None,
                    )
                except Exception as e:
                    logger.warning(f"Background dedup registration failed: {e}")

            self._executor.submit(_register_bg)

        # Thumbnails (background)
        if media_type == MediaType.IMAGE and self._image_processor:
            self._generate_thumbnails_background(file_id, final_data)

        # Background pHash dedup for images
        if self._dedup_manager and media_type == MediaType.IMAGE:
            self._executor.submit(
                self._do_background_phash_dedup,
                checksum_raw,
                file_data,
                content_type,
                user_id,
                file_size,
            )

        stored_filename = os.path.basename(storage_path)
        url = f"/api/v1/media/attachments/{stored_filename}"

        compression_info = (
            f", compressed from {file_size}" if compression_applied else ""
        )
        logger.debug(
            f"File {file_id} uploaded by user {user_id}: {filename} "
            f"(backend: {storage_backend}, size: {final_size}{compression_info})"
        )

        # Rate-limit update (synchronous: must count before returning)
        self._update_rate_limit(user_id, final_size)

        return UploadResult(
            file_id=file_id,
            filename=filename,
            content_type=content_type or "application/octet-stream",
            size=final_size,
            url=url,
            thumbnails={},
            metadata=metadata,
            checksum=checksum,
        )

    # ── upload_stream (stream path — heavily optimised) ────────────────────────

    def upload_stream(
        self,
        user_id: int,
        stream: BinaryIO,
        filename: str,
        content_type: str,
        size: int,
        tier_limit: Optional[int] = None,
    ) -> UploadResult:
        filename = self._sanitize_filename(filename)
        if not content_type:
            # SEC-232: fall back to the opaque type and let magic-byte
            # detection below decide; never guess from the client filename.
            content_type = "application/octet-stream"

        media_type = self._detect_media_type(content_type)
        self._validate_content_type(content_type, media_type)
        if size and size > 0:
            self._validate_file_size(size, media_type)

        # Bound the temp-file spool by the largest configured per-type limit so
        # an unknown/untrusted stream length cannot exhaust disk before the
        # post-read size validation runs.
        from ._config import DEFAULT_SIZE_LIMITS

        _limits = self._config.get("size_limits", DEFAULT_SIZE_LIMITS)
        # Config values drive the spool buffer and the in-memory threshold;
        # an unbounded (or negative) value could force an oversized allocation
        # or disable spooling entirely. Clamp both to sane hard ceilings.
        max_stream_bytes = bounded_int(
            max(_limits.values()) if _limits else 100 * 1024 * 1024,
            "media stream spool limit",
            minimum=1,
            maximum=2 * 1024 * 1024 * 1024,
        )
        max_in_memory = bounded_int(
            self._config.get("stream_processing_max_bytes", 8 * 1024 * 1024),
            "stream_processing_max_bytes",
            minimum=1,
            maximum=64 * 1024 * 1024,
        )
        use_memory = size is not None and size > 0 and size <= max_in_memory
        temp_path = None
        file_data = None
        quota_token = None
        try:
            if use_memory:
                # OPTIMISATION: Read small files directly into memory — no disk I/O
                file_data, bytes_read, checksum_raw, header = (
                    self._read_stream_to_memory(stream, max_in_memory)
                )
            else:
                temp_path, bytes_read, checksum_raw, header = self._read_stream_to_temp(
                    stream, max_bytes=max_stream_bytes
                )
            # The declared size is untrusted: a client can understate it to
            # pass the pre-spool check above and then stream many more bytes
            # into the temp file. Validate the bytes actually read against the
            # per-type limit and record that size, never the declared one.
            file_size = bytes_read
            self._validate_file_size(file_size, media_type)
            # Authoritative per-user tier cap. ``size`` is client-declared and
            # can be omitted or understated, so the route-resolved limit must
            # be checked against the bytes ACTUALLY read, not the declaration.
            # Fail closed before any storage/DB work; the route maps this
            # quota error to 413 just like its declared-size pre-check.
            if tier_limit is not None and file_size > tier_limit:
                raise StorageQuotaExceededError(
                    "File exceeds the maximum upload size for your account",
                    limit_bytes=tier_limit,
                    requested_bytes=file_size,
                )
            if size and size > 0 and bytes_read != size:
                raise FileSizeError(
                    "Uploaded size does not match the declared size",
                    size,
                    bytes_read,
                )

            # Content-type detection
            detected_type = self._detect_content_type(header, content_type)
            generic_types = [
                "application/octet-stream",
                "text/plain",
                "application/binary",
            ]
            if not content_type or content_type.lower() in generic_types:
                content_type = detected_type
                media_type = self._detect_media_type(content_type)

            # SECURITY: re-check the allow-list and size limit with the type
            # detected from the bytes. The declared type was validated before
            # the stream was read (and may be a looser bucket, e.g. the 25 MB
            # "document" bucket for a mislabelled PNG), so without this the
            # per-type limits can be chosen by the client's declaration.
            self._validate_content_type(content_type, media_type)
            self._validate_file_size(file_size, media_type)

            if content_type.lower() in BLOCKED_MIME_TYPES:
                raise FileTypeError(
                    f"Content type not allowed: {content_type}",
                    content_type,
                    ["This content type is blocked for security"],
                )

            # Same normalised, all-suffix extension check as the bytes path:
            # the stream/chunked sink is where a client-controlled filename
            # reaches this gate without the attachment route's stricter
            # basename sanitizer.
            if _has_blocked_extension(filename):
                raise FileTypeError(
                    "File type not allowed: executable or script extension",
                    content_type,
                    ["Executable and script files are blocked for security"],
                )

            if not self._validate_magic_bytes(header, content_type):
                raise FileTypeError(
                    f"File content does not match declared type: {content_type}",
                    content_type,
                    [
                        "File signature mismatch - "
                        "content does not match declared MIME type"
                    ],
                )

            # DEEP: large streamed uploads with a non-XML content type skip
            # the FileValidator call below (it only runs for in-memory data
            # or an XML/SVG preview). Scan the leading bytes here so a
            # polyglot such as PNG magic + ``<svg onload=...>`` cannot be
            # stored verbatim merely because it arrived as a stream.
            # In-memory payloads are deliberately skipped: the
            # ``_run_security_validation`` call below runs ``FileValidator``
            # on the same bytes, which performs the identical active-markup
            # check -- scanning here too ran the regex-heavy scan twice for
            # every browser-renderable upload.
            if is_browser_renderable(content_type) and file_data is None:
                scan_head = None
                if temp_path:
                    try:
                        with open(temp_path, "rb") as _scan_file:
                            scan_head = _scan_file.read(ACTIVE_MARKUP_SCAN_LIMIT)
                    except OSError:
                        scan_head = None
                        logger.warning(
                            "Could not inspect streamed upload for active markup"
                        )
                if scan_head is None or contains_active_markup(scan_head):
                    raise FileTypeError(
                        "File contains active or markup content",
                        content_type,
                        ["Media files may not contain scripts or markup"],
                    )

            # Security validation: run the full validator on in-memory data;
            # for streamed XML/SVG payloads sanitize the leading bytes.
            if file_data is not None:
                self._run_security_validation(file_data, filename, content_type)
            elif content_type.lower() in (
                "image/svg+xml",
                "application/xml",
                "text/xml",
                "text/html",
                "application/xhtml+xml",
            ):
                assert temp_path is not None
                self._validate_svg_preview(temp_path)

            self._check_rate_limit(user_id, file_size)
            quota_token = self._reserve_storage_quota(user_id, file_size)

            # ── Fast inline dedup (exact-hash only — no O(n) pHash scans) ──
            dedup_result = None
            if self._dedup_manager:
                try:
                    # 1. Check user blocked (1 query)
                    is_blocked_user, block_reason = self._dedup_manager.is_user_blocked(
                        user_id
                    )
                    if is_blocked_user:
                        raise FileUploadError(
                            f"User blocked from uploads: {block_reason}", filename
                        )
                    # 2. Check exact SHA256 block (1 query)
                    is_blocked_sha, sha_reason = self._dedup_manager.is_blocked(
                        checksum_raw, phash_value=None
                    )
                    if is_blocked_sha:
                        raise FileUploadError(
                            f"This content has been blocked: {sha_reason}", filename
                        )
                    # 3. Check exact SHA256 duplicate (1 query)
                    dedup_result = self._dedup_manager._check_exact_hash(checksum_raw)
                except FileUploadError:
                    raise
                except Exception as e:
                    logger.warning(f"Fast dedup check failed: {e}")

            # Load file_data for compression/metadata if not already in memory
            if file_data is None and file_size <= max_in_memory and temp_path:
                with open(temp_path, "rb") as f:
                    file_data = f.read()

            # Compression (CPU-bound — submitted to threadpool)
            compression_future = None
            if (
                self._compression_manager
                and self._compression_manager.is_enabled()
                and file_size <= max_in_memory
                and file_data is not None
            ):
                compression_future = self._executor.submit(
                    self._compression_manager.compress,
                    file_data,
                    content_type,
                )

            # Metadata extraction (CPU-bound)
            metadata = self._extract_metadata(
                file_data, filename, media_type, content_type, temp_path
            )

            # Collect compression result
            final_data = None
            compression_applied = False
            if compression_future is not None:
                try:
                    compression_result = compression_future.result()
                    if compression_result.success and compression_result.data:
                        if compression_result.compressed_size < file_size:
                            final_data = compression_result.data
                            compression_applied = True
                            if compression_result.format:
                                content_type = compression_result.format
                                media_type = self._detect_media_type(content_type)
                except Exception as e:
                    logger.warning(f"Compression failed, using original: {e}")

            # Storage
            stored_data_size = file_size
            checksum = checksum_raw
            storage, storage_backend = self._get_storage_for_file(
                content_type, file_size
            )
            storage_path = self._generate_storage_path(
                filename, media_type, content_type
            )

            if final_data is not None:
                storage.store(final_data, storage_path, content_type)
                stored_data_size = len(final_data)
                checksum = self._compute_checksum(final_data)
            elif file_data is not None:
                # OPTIMISATION: Use in-memory data directly
                storage.store(file_data, storage_path, content_type)
            else:
                assert temp_path is not None
                with open(temp_path, "rb") as f:
                    storage.store_stream(f, storage_path, content_type, file_size)

            file_id = self._generate_id()
            now = self._get_timestamp()
            metadata_json = json.dumps(metadata) if metadata else None

            # Store file with scan_status=PENDING — scan runs in background
            self._db.execute(
                """INSERT INTO media_files
                   (id, filename, original_filename, content_type, size, media_type,
                    storage_backend, storage_path, checksum, uploaded_by, uploaded_at,
                    metadata, scan_status, scan_result, deleted)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                (
                    file_id,
                    os.path.basename(storage_path),
                    filename,
                    content_type,
                    stored_data_size,
                    (media_type.value if media_type else ""),
                    storage_backend,
                    storage_path,
                    checksum,
                    user_id,
                    now,
                    metadata_json,
                    ScanStatus.PENDING.value,
                    None,
                ),
            )

            # Keep the identity-metadata cache coherent with the new row.
            self._prime_file_meta(
                file_id, os.path.basename(storage_path), user_id, checksum
            )

            # Background malware scan — fire-and-forget. The scan helper
            # retrieves the bytes from storage when ``file_data`` is None
            # (large / streamed / chunked uploads), so every upload is scanned.
            self._executor.submit(self._background_scan, file_id, file_data, user_id)

            # Background dedup registration
            if dedup_result and self._dedup_manager is not None:

                def _register_bg():
                    try:
                        self._dedup_manager.register_file(
                            hash_value=checksum,
                            file_size=stored_data_size,
                            content_type=content_type,
                            storage_path=storage_path,
                            storage_backend=storage_backend,
                            timestamp=now,
                            phash_value=None,
                        )
                    except Exception as e:
                        logger.warning(f"Background dedup registration failed: {e}")

                self._executor.submit(_register_bg)

            # Background thumbnails
            if (
                media_type == MediaType.IMAGE
                and self._image_processor
                and file_data is not None
            ):
                self._generate_thumbnails_background(file_id, file_data)

            stored_filename = os.path.basename(storage_path)
            url = f"/api/v1/media/attachments/{stored_filename}"

            compression_info = (
                f", compressed from {file_size}" if compression_applied else ""
            )
            logger.debug(
                f"File {file_id} uploaded via stream by user {user_id}: {filename} "
                f"(backend: {storage_backend}, size: {stored_data_size}"
                f"{compression_info})"
            )

            result = UploadResult(
                file_id=file_id,
                filename=filename,
                content_type=content_type,
                size=stored_data_size,
                url=url,
                thumbnails={},
                metadata=metadata if metadata else None,
                checksum=checksum,
            )

            # Rate-limit update (synchronous) + background pHash dedup
            self._update_rate_limit(user_id, result.size)
            if (
                self._dedup_manager
                and media_type == MediaType.IMAGE
                and file_data is not None
            ):
                self._executor.submit(
                    self._do_background_phash_dedup,
                    checksum_raw,
                    file_data,
                    content_type,
                    user_id,
                    file_size,
                )
            return result
        finally:
            self._release_storage_quota(quota_token)
            if temp_path:
                try:
                    os.unlink(temp_path)
                except OSError as unlink_error:
                    # Best-effort cleanup of a partial upload; the caller already
                    # receives the original upload error.
                    logger.debug(f"upload temp file unlink failed: {unlink_error}")

    # ── upload_attachment ──────────────────────────────────────────────────────

    def upload_attachment(
        self,
        user_id: int,
        file_data: bytes,
        filename: str,
        content_type: Optional[str] = None,
    ) -> AttachmentData:
        result = self.upload_file(user_id, file_data, filename, content_type)
        metadata = result.metadata or {}
        metadata["file_id"] = result.file_id
        return AttachmentData(
            filename=result.filename,
            content_type=result.content_type,
            size=result.size,
            url=result.url,
            metadata=metadata if metadata else None,
        )

    # ── metadata extraction helper ─────────────────────────────────────────────

    def _extract_metadata(
        self,
        file_data: Optional[bytes],
        filename: str,
        media_type: MediaType,
        content_type: str,
        temp_path: Optional[str] = None,
    ) -> dict:
        """Extract image/video metadata.  Returns empty dict on failure."""
        metadata: dict = {}
        if media_type == MediaType.IMAGE and self._image_processor:
            if file_data is not None:
                try:
                    img_meta = self._image_processor.get_metadata(file_data)
                    metadata = {
                        "width": img_meta.width,
                        "height": img_meta.height,
                        "format": img_meta.format,
                        "has_alpha": img_meta.has_alpha,
                        "animated": img_meta.animated,
                    }
                except ImageProcessingError as e:
                    raise FileUploadError(str(e), filename)
                except Exception as e:
                    logger.warning(f"Failed to extract image metadata: {e}")
        elif (
            media_type == MediaType.VIDEO
            and self._video_processor
            and self._video_processor.is_available()
        ):
            try:
                if file_data is not None:
                    vid_meta = self._video_processor.get_metadata_from_bytes(file_data)
                else:
                    assert temp_path is not None
                    vid_meta = self._video_processor.get_metadata(temp_path)
                metadata = {
                    "width": vid_meta.width,
                    "height": vid_meta.height,
                    "duration": vid_meta.duration,
                    "codec": vid_meta.codec,
                }
            except Exception as e:
                logger.warning(f"Failed to extract video metadata: {e}")
        return metadata
