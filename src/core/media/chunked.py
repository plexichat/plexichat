"""
Chunked uploads - Support for large file uploads with resumability.

Provides:
- Chunked upload sessions
- Resumable uploads
- Progress tracking
- Session cleanup
"""

from src.core.security.hardening import HardeningViolation, bounded_int, safe_join

import os
import time
import json
import hashlib
import tempfile
from typing import Optional, List, Set

from src.core.database.core.schema_splitter import split_sql_statements
from dataclasses import dataclass
from enum import Enum

import utils.logger as logger
import utils.config as config


#: Hard cap on the number of active upload sessions a single listing may
#: return. Sessions are cheap to create, so without a cap one request could
#: materialise an unbounded response (and an unbounded validation cost) for the
#: caller. 200 matches the storage-file listing cap and is far above any
#: realistic number of concurrently active uploads.
MAX_USER_SESSIONS = 200

# A single expired-upload sweep must stay bounded. The maintenance loop runs
# every few minutes, so capping the due set per pass lets a large backlog drain
# over successive cycles instead of materialising every expired row (and its
# temp path) in one unbounded query. The same cap bounds the batched DELETE's
# bind parameters so no driver's variable limit can be hit.
_SWEEP_BATCH_SIZE = 500

#: PostgreSQL advisory-lock namespace for the per-user active-session cap.
#: Dedicated to this quota so it never over-serialises (or is confused with) the
#: storage-quota reservation lock or any of the other quota namespaces.
_CHUNKED_SESSION_LOCK_NAMESPACE = 160

# One statement re-checks the per-user active-session cap at the instant of the
# insert. The old flow ran a ``SELECT COUNT(*)`` quota check and only then
# issued a separate bare INSERT; two concurrent callers could both read a
# below-cap count and both insert, pushing a user past
# ``max_active_sessions_per_user`` and letting them hoard sparse temp files (a
# TOCTOU cap bypass of the same class already fixed for emoji/sticker/role/app).
# The guard subquery sees the table state *before* the new row exists, so exactly
# the callers that still fit get a row and ``rowcount == 0`` is an authoritative
# "limit reached" signal. SQLite serialises this single statement with its write
# lock; PostgreSQL needs the advisory xact lock in ``create_session`` because
# READ COMMITTED would let two statements both see a stale count.
_ATOMIC_SESSION_INSERT_SQL = """
INSERT INTO media_upload_sessions
    (id, user_id, filename, content_type, total_size, chunk_size,
     total_chunks, uploaded_chunks, uploaded_bytes, status,
     created_at, updated_at, expires_at, temp_path)
SELECT ?, ?, ?, ?, ?, ?, ?, 0, 0, 'pending', ?, ?, ?, ?
WHERE (
    SELECT COUNT(*) FROM media_upload_sessions
    WHERE user_id = ? AND expires_at > ?
      AND status NOT IN ('completed', 'expired')
) < ?
"""


class UploadSessionStatus(Enum):
    """Status of an upload session."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    # Terminal, single-use state set by the atomic CAS in
    # ``complete_session_stream``. A session in this state has been handed to
    # the durable-upload step and must never be redeemable (or writable) again.
    REDEEMING = "redeeming"
    FAILED = "failed"
    EXPIRED = "expired"


@dataclass
class UploadSession:
    """Represents a chunked upload session."""

    id: str
    user_id: int
    filename: str
    content_type: str
    total_size: int
    chunk_size: int
    total_chunks: int
    uploaded_chunks: int
    uploaded_bytes: int
    status: UploadSessionStatus
    created_at: int
    updated_at: int
    expires_at: int
    temp_path: Optional[str] = None
    checksum: Optional[str] = None
    received_chunks: Optional[str] = None


@dataclass
class ChunkUploadResult:
    """Result of uploading a chunk."""

    success: bool
    session_id: str
    chunk_index: int
    uploaded_chunks: int
    total_chunks: int
    progress_percent: float
    is_complete: bool
    error: Optional[str] = None


SCHEMA = """
-- Chunked upload sessions
CREATE TABLE IF NOT EXISTS media_upload_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    total_size INTEGER NOT NULL,
    chunk_size INTEGER NOT NULL,
    total_chunks INTEGER NOT NULL,
    uploaded_chunks INTEGER NOT NULL DEFAULT 0,
    uploaded_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    temp_path TEXT,
    checksum TEXT,
    chunk_checksums TEXT,
    received_chunks TEXT
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_upload_sessions_user ON media_upload_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_status ON media_upload_sessions(status);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_expires ON media_upload_sessions(expires_at);
"""


def create_tables(db) -> None:
    """Create chunked upload tables."""
    statements = split_sql_statements(SCHEMA)
    for statement in statements:
        if statement:
            try:
                converted = (
                    db.convert_schema(statement)
                    if hasattr(db, "convert_schema")
                    else statement
                )
                db.execute(converted)
            except Exception as e:
                logger.error(f"Failed to create chunked upload table: {e}")


class ChunkedUploadManager:
    """Manages chunked file uploads."""

    # In-memory completion cap. Sessions larger than this MUST go through
    # complete_session_stream(); the buffered path refuses them explicitly
    # (never silently truncates). Configurable via
    # media.chunked_upload.max_buffered_completion_bytes.
    _MAX_COMPLETE_SESSION_BYTES = 25 * 1024 * 1024  # 25 MiB

    def __init__(self, db):
        """Initialize chunked upload manager."""
        self._db = db
        self._config = self._load_config()
        self._temp_dir = self._ensure_temp_dir()

    def _load_config(self) -> dict:
        """Load chunked upload configuration."""
        media_config = config.get("media", {})
        chunked_config = media_config.get("chunked_upload", {})

        return {
            "enabled": chunked_config.get("enabled", True),
            "chunk_size": chunked_config.get("chunk_size", 5 * 1024 * 1024),  # 5MB
            "max_chunks": chunked_config.get("max_chunks", 200),
            "session_timeout": chunked_config.get("session_timeout", 3600),  # 1 hour
            "max_active_sessions_per_user": chunked_config.get(
                "max_active_sessions_per_user", 5
            ),
            "cleanup_interval": chunked_config.get(
                "cleanup_interval", 300
            ),  # 5 minutes
            "max_buffered_completion_bytes": chunked_config.get(
                "max_buffered_completion_bytes",
                self._MAX_COMPLETE_SESSION_BYTES,
            ),
        }

    def _create_tables(self):
        """Create chunked upload tables."""
        create_tables(self._db)

    def _ensure_temp_dir(self) -> str:
        """Ensure temp directory exists."""
        media_config = config.get("media", {})
        temp_dir = media_config.get("temp_dir", tempfile.gettempdir())
        upload_temp = os.path.join(temp_dir, "chunked_uploads")
        # A spool directory we create is private from the start. An existing
        # one is left untouched -- an operator may have pointed the spool at a
        # shared directory and chmod'ing that would be destructive. ``mode``
        # only applies to the leaf we create, never to pre-existing parents.
        os.makedirs(upload_temp, mode=0o700, exist_ok=True)
        return upload_temp

    def _confine_temp_path(self, temp_path: Optional[str]) -> str:
        """Resolve a session temp path, refusing anything outside the temp dir.

        The path is read back from the sessions table on every chunk write and
        completion. A tampered row must never make the server open or unlink
        an arbitrary file, so the value is confined to the managed directory.
        """
        if not temp_path:
            raise RuntimeError("Upload session temp file missing")
        return safe_join(self._temp_dir, temp_path)

    def _validate_total_size(self, content_type: str, total_size: int) -> bool:
        """Validate declared total size against per-type upload limits."""
        from ._config import DEFAULT_SIZE_LIMITS
        from ._validation import detect_media_type

        # Shared classification with the direct upload pipeline so the
        # chunked path applies identical per-type buckets (docx/zip/etc.
        # count as documents, not "other").
        type_key = detect_media_type(content_type).value

        media_config = config.get("media", {})
        limits = media_config.get("size_limits", DEFAULT_SIZE_LIMITS)
        max_size = limits.get(type_key, limits.get("other", 10 * 1024 * 1024))

        try:
            from utils.licensing import (
                get_license_limit,
                is_free_tier,
                is_limit_enforced,
            )

            if not is_free_tier():
                _mb = get_license_limit("max_file_size_mb", default=-1)
                if is_limit_enforced(_mb):
                    _lic_bytes = _mb * 1024 * 1024
                    if _lic_bytes < max_size:
                        max_size = _lic_bytes
        except (RuntimeError, ImportError):
            # Fail CLOSED: an uninitialised license manager or a missing
            # licensing module used to be swallowed here, silently dropping the
            # licensed ``max_file_size_mb`` ceiling and falling back to the
            # looser configured limit. That let a licensed instance accept
            # oversized files through the chunked-upload path even though the
            # direct-upload path (_ValidationMixin) denied them. Free tier
            # short-circuits above before a cap is evaluated, so this handler
            # only runs when a licensed cap was expected but could not be
            # verified -- deny the session when that happens.
            return False

        return total_size <= max_size

    def is_enabled(self) -> bool:
        """Check if chunked uploads are enabled."""
        return self._config["enabled"]

    def create_session(
        self, user_id: int, filename: str, content_type: str, total_size: int
    ) -> Optional[UploadSession]:
        """
        Create a new upload session.

        Args:
            user_id: User ID
            filename: Original filename
            content_type: MIME type
            total_size: Total file size in bytes

        Returns:
            UploadSession or None if failed
        """
        if not self.is_enabled():
            return None

        if total_size is None or total_size <= 0:
            logger.warning(f"Invalid total_size for chunked upload: {total_size}")
            return None

        # Enforce the same per-type size limits as the direct upload path so
        # chunked uploads cannot bypass them.
        if not self._validate_total_size(content_type, total_size):
            logger.warning(
                f"Chunked upload rejected: {total_size} bytes exceeds limit for {content_type}"
            )
            return None

        # Cap concurrent active sessions per user to stop temp-file hoarding.
        active = self._db.fetch_one(
            """SELECT COUNT(*) AS cnt FROM media_upload_sessions
               WHERE user_id = ? AND expires_at > ? AND status NOT IN ('completed', 'expired')""",
            (user_id, int(time.time() * 1000)),
        )
        max_active_sessions = int(self._config.get("max_active_sessions_per_user", 5))
        # ``fetch_one`` may return either a mapping (sqlite dict cursor /
        # valkey) or a bare tuple (raw adapter), so read the count by
        # position when we do not get a mapping.
        active_count = (
            active["cnt"] if isinstance(active, dict) else (active[0] if active else 0)
        )
        if active_count >= max_active_sessions:
            logger.warning(
                f"User {user_id} has too many active chunked upload sessions"
            )
            return None

        chunk_size = bounded_int(
            self._config["chunk_size"], "chunk_size", minimum=1024, maximum=67108864
        )
        total_size = bounded_int(
            total_size, "total_size", minimum=1, maximum=10737418240
        )
        total_chunks = (total_size + chunk_size - 1) // chunk_size

        if total_chunks > self._config["max_chunks"]:
            logger.warning(f"File too large for chunked upload: {total_chunks} chunks")
            return None

        import secrets

        session_id = secrets.token_urlsafe(32)

        now = int(time.time() * 1000)
        expires_at = now + (self._config["session_timeout"] * 1000)

        # Persist only a RELATIVE storage key in the shared sessions table.
        # The absolute temp path is node-local: on a multi-node deployment the
        # next chunk (or the completion request) may be routed to a different
        # node, which would read back this row and try to open the uploader's
        # path -- absent on that node, or outside its managed temp dir and so
        # rejected by ``_confine_temp_path``. Every reader already resolves the
        # DB value through that helper, so a relative key is rebased onto each
        # node's own configured temp directory at read time.
        temp_key = f"{session_id}.tmp"
        temp_path = safe_join(self._temp_dir, temp_key)

        # Pre-allocate file. ``open(path, "wb")`` uses the process umask
        # (0644 under the common 022), which left every in-progress upload --
        # private user media, documents, avatars -- world-readable in the
        # spool directory. O_EXCL|O_NOFOLLOW with an explicit 0600 means there
        # is never a world-readable window and a symlink planted at the spool
        # path is refused. fchmod pins the mode even under an unusual umask.
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(temp_path, flags, 0o600)
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                else:  # pragma: no cover - POSIX uses fchmod
                    os.chmod(temp_path, 0o600)
                handle = os.fdopen(fd, "wb")
            except Exception:
                os.close(fd)
                raise
            with handle:
                handle.seek(total_size - 1)
                handle.write(b"\0")
        except Exception as e:
            logger.error(f"Failed to create temp file: {e}")
            return None

        # PostgreSQL READ COMMITTED would let two concurrent guarded INSERTs
        # both see a stale below-cap count. Serialise per user with an advisory
        # xact lock inside a transaction. Namespace 160 is dedicated to this
        # cap; masking to 30 bits keeps the key inside signed int4 range.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (_CHUNKED_SESSION_LOCK_NAMESPACE, int(user_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            cursor = self._db.execute(
                _ATOMIC_SESSION_INSERT_SQL,
                (
                    session_id,
                    user_id,
                    filename,
                    content_type,
                    total_size,
                    chunk_size,
                    total_chunks,
                    now,
                    now,
                    expires_at,
                    temp_key,
                    user_id,
                    now,
                    max_active_sessions,
                ),
            )
            # rowcount 0 means the count guard found this user already at (or
            # over) the cap at insert time -- a concurrent caller committed
            # after the advisory read. Fail closed: no session row and no
            # orphaned pre-allocated temp file.
            if getattr(cursor, "rowcount", 0) != 1:
                if is_postgres:
                    self._db.rollback()
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
                logger.warning(
                    f"User {user_id} has too many active chunked upload sessions"
                )
                return None
            if is_postgres:
                self._db.commit()
        except Exception:
            if is_postgres:
                try:
                    self._db.rollback()
                except Exception:
                    pass
            # The sparse file was pre-allocated before the session row existed,
            # so cleanup_expired() (which walks session rows) can never reap
            # it. Unlink it on the failed-insert path or every failed create
            # leaks a file of up to total_size bytes with no owner. Preserve
            # the original exception -- callers still observe the DB failure.
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise

        logger.debug(
            f"Created upload session {session_id} for {filename} ({total_chunks} chunks)"
        )

        return UploadSession(
            id=session_id,
            user_id=user_id,
            filename=filename,
            content_type=content_type,
            total_size=total_size,
            chunk_size=chunk_size,
            total_chunks=total_chunks,
            uploaded_chunks=0,
            uploaded_bytes=0,
            status=UploadSessionStatus.PENDING,
            created_at=now,
            updated_at=now,
            expires_at=expires_at,
            temp_path=temp_path,
        )

    def get_session(self, session_id: str, user_id: int) -> Optional[UploadSession]:
        """Get an upload session."""
        row = self._db.fetch_one(
            """SELECT id, user_id, filename, content_type, total_size, chunk_size,
                      total_chunks, uploaded_chunks, uploaded_bytes, status,
                      created_at, updated_at, expires_at, temp_path, checksum,
                      received_chunks
               FROM media_upload_sessions
               WHERE id = ? AND user_id = ?""",
            (session_id, user_id),
        )

        if not row:
            return None

        if isinstance(row, dict):
            return UploadSession(
                id=row["id"],
                user_id=row["user_id"],
                filename=row["filename"],
                content_type=row["content_type"],
                total_size=row["total_size"],
                chunk_size=row["chunk_size"],
                total_chunks=row["total_chunks"],
                uploaded_chunks=row["uploaded_chunks"],
                uploaded_bytes=row["uploaded_bytes"],
                status=UploadSessionStatus(row["status"]),
                created_at=row["created_at"],
                updated_at=row["updated_at"],
                expires_at=row["expires_at"],
                temp_path=row["temp_path"],
                checksum=row["checksum"],
                received_chunks=row.get("received_chunks"),
            )
        else:
            return UploadSession(
                id=row[0],
                user_id=row[1],
                filename=row[2],
                content_type=row[3],
                total_size=row[4],
                chunk_size=row[5],
                total_chunks=row[6],
                uploaded_chunks=row[7],
                uploaded_bytes=row[8],
                status=UploadSessionStatus(row[9]),
                created_at=row[10],
                updated_at=row[11],
                expires_at=row[12],
                temp_path=row[13],
                checksum=row[14],
                received_chunks=row[15],
            )

    def _record_chunk_progress(
        self,
        session_id: str,
        chunk_index: int,
        chunk_len: int,
        now: int,
        max_retries: int = 5,
    ) -> Optional[tuple]:
        """Atomically record a received chunk.

        Re-reads the session row, merges the chunk index into
        ``received_chunks``, and writes it back guarded by the previously read
        ``updated_at`` (optimistic concurrency). Returns
        ``(uploaded_chunks, uploaded_bytes, is_complete)`` or ``None`` if the
        update could not be applied without conflicts.
        """
        for _ in range(max_retries):
            current = self._db.fetch_one(
                """SELECT uploaded_chunks, uploaded_bytes, received_chunks, updated_at,
                          total_chunks
                   FROM media_upload_sessions WHERE id = ?""",
                (session_id,),
            )
            if not current:
                return None

            # ``fetch_one`` may return either a mapping (sqlite dict cursor /
            # valkey) or a bare tuple (raw adapter), so read the columns by
            # position when we do not get a mapping. ``total_chunks`` is
            # immutable for the session's lifetime, so reading it in this same
            # SELECT removes a second per-chunk round-trip (see below).
            if isinstance(current, dict):
                _received_chunks = current["received_chunks"]
                _uploaded_bytes = current["uploaded_bytes"]
                _updated_at = current["updated_at"]
                total_chunks = current.get("total_chunks")
            else:
                _received_chunks = current[2]
                _uploaded_bytes = current[1]
                _updated_at = current[3]
                total_chunks = current[4] if len(current) > 4 else None

            try:
                received: Set[int] = set(
                    int(x) for x in json.loads(_received_chunks or "[]")
                )
            except Exception:
                received = set()

            is_new_chunk = chunk_index not in received
            received.add(chunk_index)

            uploaded_chunks = len(received)
            if is_new_chunk:
                uploaded_bytes = _uploaded_bytes + chunk_len
            else:
                uploaded_bytes = _uploaded_bytes

            # ``total_chunks`` came from the progress SELECT above. It used to
            # be fetched with a second SELECT on every chunk (and again on every
            # optimistic-concurrency retry), doubling the DB work on the upload
            # hot path for a value that never changes. Fall back to the count we
            # just computed only for legacy adapters that omit the column.
            if total_chunks is None:
                total_chunks = uploaded_chunks
            is_complete = uploaded_chunks >= total_chunks
            status = "completed" if is_complete else "in_progress"

            cursor = self._db.execute(
                """UPDATE media_upload_sessions
                   SET uploaded_chunks = ?, uploaded_bytes = ?, status = ?,
                       received_chunks = ?, updated_at = ?
                   WHERE id = ? AND updated_at = ?""",
                (
                    uploaded_chunks,
                    uploaded_bytes,
                    status,
                    json.dumps(sorted(received)),
                    now,
                    session_id,
                    _updated_at,
                ),
            )
            # An unknown rowcount (DB-API ``None``/``-1``) or a driver
            # that omits ``rowcount`` is NOT proof that this optimistic-
            # concurrency write won the CAS: the old truthy default of
            # ``1`` reported a losing/failed guarded UPDATE as a
            # successfully recorded chunk. ``bool`` is an ``int``
            # subclass but is never an affected-row count.
            rowcount = getattr(cursor, "rowcount", None)
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                continue
            return uploaded_chunks, uploaded_bytes, is_complete

        logger.warning(
            f"Failed to record chunk progress for {session_id} after {max_retries} retries"
        )
        return None

    def upload_chunk(
        self,
        session_id: str,
        user_id: int,
        chunk_index: int,
        chunk_data: bytes,
        chunk_checksum: Optional[str] = None,
    ) -> ChunkUploadResult:
        """
        Upload a chunk to a session.

        Args:
            session_id: Session ID
            user_id: User ID
            chunk_index: Zero-based chunk index
            chunk_data: Chunk bytes
            chunk_checksum: Optional SHA-256 checksum (lowercase hex) for
                verification

        Returns:
            ChunkUploadResult
        """
        session = self.get_session(session_id, user_id)

        if not session:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=0,
                total_chunks=0,
                progress_percent=0,
                is_complete=False,
                error="Session not found",
            )

        # Check if session expired
        now = int(time.time() * 1000)
        if now > session.expires_at:
            self._expire_session(session_id)
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=0,
                is_complete=False,
                error="Session expired",
            )

        # Fail closed: once a session is COMPLETED (or has been handed to the
        # single-use redemption CAS as REDEEMING) it must not accept more chunk
        # writes. Otherwise a post-completion re-upload would run
        # ``_record_chunk_progress`` again and reset the status to
        # ``completed``/``in_progress``, re-opening the redeem path after it
        # had already been consumed by a concurrent caller.
        if session.status in (
            UploadSessionStatus.COMPLETED,
            UploadSessionStatus.REDEEMING,
        ):
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error="Session is not accepting chunks",
            )

        # Validate chunk index
        if chunk_index < 0 or chunk_index >= session.total_chunks:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error=f"Invalid chunk index: {chunk_index}",
            )

        # Verify checksum if provided using SHA-256.
        if chunk_checksum:
            checksum = chunk_checksum.strip().lower()
            actual_checksum = hashlib.sha256(chunk_data).hexdigest()

            if actual_checksum != checksum:
                return ChunkUploadResult(
                    success=False,
                    session_id=session_id,
                    chunk_index=chunk_index,
                    uploaded_chunks=session.uploaded_chunks,
                    total_chunks=session.total_chunks,
                    progress_percent=(session.uploaded_chunks / session.total_chunks)
                    * 100,
                    is_complete=False,
                    error="Checksum mismatch",
                )

        # Track distinct received chunk indices so a client cannot "complete" an
        # upload by resending the same chunk over and over (which would leave the
        # rest of the file as pre-allocated zero bytes). (M7 fix)
        received: Set[int] = set()
        if session.received_chunks:
            try:
                received = set(int(x) for x in json.loads(session.received_chunks))
            except Exception:
                received = set()

        # SECURITY: every chunk must carry exactly its expected byte length:
        # ``min(chunk_size, total_size - offset)`` (the last chunk may be
        # shorter than chunk_size). Rejecting only *oversized* chunks left a
        # partial-upload hole: a client could send a single byte for every
        # chunk index, still reach ``uploaded_chunks == total_chunks``, and
        # have the session marked COMPLETED. Completion then reads the whole
        # pre-allocated temp file, padding the missing bytes with zeros and
        # accepting a file the client never actually uploaded. Enforcing the
        # exact length here keeps completion honest and lets a client retry a
        # rejected chunk with the full payload.
        offset = chunk_index * session.chunk_size
        max_len = min(session.chunk_size, session.total_size - offset)
        if len(chunk_data) != max_len:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error=f"Chunk size {len(chunk_data)} does not match expected {max_len} bytes",
            )

        # Write chunk to temp file
        try:
            with open(self._confine_temp_path(session.temp_path), "r+b") as f:
                f.seek(offset)
                f.write(chunk_data)
        except Exception as e:
            logger.error(f"Failed to write chunk: {e}")
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=len(received),
                total_chunks=session.total_chunks,
                progress_percent=(len(received) / session.total_chunks) * 100,
                is_complete=False,
                error=f"Write failed: {e}",
            )

        result = self._record_chunk_progress(
            session_id, chunk_index, len(chunk_data), now
        )
        if result is None:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error="Concurrent update conflict; retry the chunk",
            )

        uploaded_chunks, uploaded_bytes, is_complete = result

        progress = (uploaded_chunks / session.total_chunks) * 100

        logger.debug(
            f"Chunk {chunk_index + 1}/{session.total_chunks} uploaded for session {session_id} ({progress:.1f}%)"
        )

        return ChunkUploadResult(
            success=True,
            session_id=session_id,
            chunk_index=chunk_index,
            uploaded_chunks=uploaded_chunks,
            total_chunks=session.total_chunks,
            progress_percent=progress,
            is_complete=is_complete,
        )

    def upload_chunk_stream(
        self,
        session_id: str,
        user_id: int,
        chunk_index: int,
        chunk_stream,
        chunk_checksum: Optional[str] = None,
    ) -> ChunkUploadResult:
        session = self.get_session(session_id, user_id)

        if not session:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=0,
                total_chunks=0,
                progress_percent=0,
                is_complete=False,
                error="Session not found",
            )

        now = int(time.time() * 1000)
        if now > session.expires_at:
            self._expire_session(session_id)
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=0,
                is_complete=False,
                error="Session expired",
            )

        # Fail closed on a consumed session (see the identical guard in
        # ``upload_chunk``): after completion/redemption no more bytes may be
        # written, or ``_record_chunk_progress`` could reset REDEEMING back to
        # COMPLETED and allow a second redemption.
        if session.status in (
            UploadSessionStatus.COMPLETED,
            UploadSessionStatus.REDEEMING,
        ):
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error="Session is not accepting chunks",
            )

        if chunk_index < 0 or chunk_index >= session.total_chunks:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error=f"Invalid chunk index: {chunk_index}",
            )

        # Hash only when there is an expected digest to verify against. The
        # streamed path used to run SHA-256 over every chunk unconditionally and
        # then discard the digest unless ``chunk_checksum`` was supplied: on a
        # 50 MiB probe that was 0.048 s of 0.081 s (59%) burned on a value nobody
        # read. The buffered ``upload_chunk`` path already hashes only to verify.
        checksum = hashlib.sha256() if chunk_checksum else None
        bytes_written = 0

        # SECURITY: cap this chunk at its allowed length (chunk size, bounded
        # by the remaining bytes of the declared total) so oversized streams
        # cannot bypass per-file size limits, and require the FULL expected
        # length so an under-length stream cannot mark a session COMPLETED and
        # accept a zero-padded partial upload (same invariant as upload_chunk).
        offset = chunk_index * session.chunk_size
        max_len = min(session.chunk_size, session.total_size - offset)
        exceeded = False

        # SECURITY: ``temp_path`` is read back from the sessions table on every
        # chunk write. Confine it to the managed temp directory exactly as the
        # buffered ``upload_chunk``, completion and cleanup paths do -- otherwise
        # a tampered/forged session row could make the server seek-and-write
        # caller-controlled bytes into any file it can open (arbitrary file
        # modification, e.g. an SSH key or application source).
        try:
            confined_path = self._confine_temp_path(session.temp_path)
        except (HardeningViolation, RuntimeError) as exc:
            logger.error(f"Refusing unsafe upload session temp path: {exc}")
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error="Unsafe session temp path",
            )

        try:
            with open(confined_path, "r+b") as f:
                f.seek(offset)
                while True:
                    chunk = chunk_stream.read(65536)
                    if not chunk:
                        break
                    bytes_written += len(chunk)
                    if bytes_written > max_len:
                        exceeded = True
                        break
                    f.write(chunk)
                    if checksum is not None:
                        checksum.update(chunk)
        except Exception as e:
            logger.error(f"Failed to write chunk stream: {e}")
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error=f"Write failed: {e}",
            )

        if exceeded or bytes_written != max_len:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error=f"Chunk size {bytes_written} does not match expected {max_len} bytes",
            )

        if chunk_checksum:
            expected = chunk_checksum.strip().lower()
            assert checksum is not None  # created above iff chunk_checksum
            actual_checksum = checksum.hexdigest()
            if actual_checksum != expected:
                return ChunkUploadResult(
                    success=False,
                    session_id=session_id,
                    chunk_index=chunk_index,
                    uploaded_chunks=session.uploaded_chunks,
                    total_chunks=session.total_chunks,
                    progress_percent=(session.uploaded_chunks / session.total_chunks)
                    * 100,
                    is_complete=False,
                    error="Checksum mismatch",
                )

        # Track distinct received chunk indices (see M7 fix in upload_chunk) and
        # persist progress atomically via optimistic concurrency.
        result = self._record_chunk_progress(
            session_id, chunk_index, bytes_written, now
        )
        if result is None:
            return ChunkUploadResult(
                success=False,
                session_id=session_id,
                chunk_index=chunk_index,
                uploaded_chunks=session.uploaded_chunks,
                total_chunks=session.total_chunks,
                progress_percent=(session.uploaded_chunks / session.total_chunks) * 100,
                is_complete=False,
                error="Concurrent update conflict; retry the chunk",
            )

        uploaded_chunks, uploaded_bytes, is_complete = result

        progress = (uploaded_chunks / session.total_chunks) * 100

        logger.debug(
            f"Chunk {chunk_index + 1}/{session.total_chunks} streamed for session {session_id} ({progress:.1f}%)"
        )

        return ChunkUploadResult(
            success=True,
            session_id=session_id,
            chunk_index=chunk_index,
            uploaded_chunks=uploaded_chunks,
            total_chunks=session.total_chunks,
            progress_percent=progress,
            is_complete=is_complete,
        )

    def complete_session(self, session_id: str, user_id: int) -> Optional[bytes]:
        """
        Complete an upload session and return the assembled file.

        Args:
            session_id: Session ID
            user_id: User ID

        Returns:
            Complete file bytes or None if failed
        """
        session = self.get_session(session_id, user_id)

        if not session:
            return None

        if session.status != UploadSessionStatus.COMPLETED:
            logger.warning(f"Session {session_id} not complete: {session.status}")
            return None

        try:
            cap = int(
                self._config.get(
                    "max_buffered_completion_bytes",
                    self._MAX_COMPLETE_SESSION_BYTES,
                )
            )
            if session.total_size > cap:
                logger.warning(
                    f"Refusing in-memory completion for session {session_id} "
                    f"({session.total_size} bytes exceeds buffered cap {cap}). "
                    "Large sessions MUST use complete_session_stream() / the "
                    "streaming completion route; the buffered path never "
                    "truncates silently."
                )
                return None

            with open(self._confine_temp_path(session.temp_path), "rb") as f:
                file_data = f.read(session.total_size)

            # Cleanup
            self._cleanup_session(session_id)

            return file_data
        except Exception as e:
            logger.error(f"Failed to read completed upload: {e}")
            return None

    def complete_session_stream(
        self, session_id: str, user_id: int
    ) -> Optional[UploadSession]:
        session = self.get_session(session_id, user_id)

        if not session:
            return None

        if session.status != UploadSessionStatus.COMPLETED:
            logger.warning(f"Session {session_id} not complete: {session.status}")
            return None

        try:
            confined_path = self._confine_temp_path(session.temp_path)
        except (HardeningViolation, RuntimeError) as exc:
            logger.error(f"Refusing unsafe upload session temp path: {exc}")
            return None

        # Single-use, owner-bound redemption. ``complete_session_stream`` used
        # to be a pure read: two callers could both observe COMPLETED and both
        # hand the same assembled temp file to the durable-upload pipeline,
        # reserving storage quota twice for one upload (and racing read vs.
        # write on the temp file). Flip the row COMPLETED -> REDEEMING with an
        # atomic compare-and-set keyed on the owner and the last-seen
        # ``updated_at``; exactly one caller wins and every other fails closed
        # with ``None``. The route still cancels the row/temp file after the
        # durable upload, and ``cancel_session`` works for any status.
        now = int(time.time() * 1000)
        cursor = self._db.execute(
            """UPDATE media_upload_sessions
               SET status = 'redeeming', updated_at = ?
               WHERE id = ? AND user_id = ? AND status = 'completed'
                 AND updated_at = ?""",
            (now, session_id, user_id, session.updated_at),
        )
        # An unknown rowcount (DB-API ``None``/``-1``) or a driver that omits
        # ``rowcount`` is NOT proof that this caller won the single-use claim;
        # the old literal default of ``1`` treated every such driver as the
        # winner, letting two callers redeem the same assembled upload.
        # ``bool`` is an ``int`` subclass but is never an affected-row count.
        rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rowcount, int) or isinstance(rowcount, bool) or rowcount < 1:
            logger.warning(
                f"Refusing duplicate redemption of upload session {session_id} "
                f"for user {user_id}"
            )
            return None

        # Callers open ``session.temp_path`` verbatim to hand the assembled file
        # to the upload pipeline. Return the confined/resolved path rather than
        # the raw DB value so the confinement check cannot be bypassed by a
        # caller that trusts the returned session, or by a path swap between
        # validation and use.
        session.temp_path = confined_path
        session.status = UploadSessionStatus.REDEEMING
        return session

    def cancel_session(self, session_id: str, user_id: int) -> bool:
        """Cancel an upload session."""
        session = self.get_session(session_id, user_id)
        if not session:
            return False

        self._cleanup_session(session_id)
        return True

    def _expire_session(self, session_id: str):
        """Mark session as expired."""
        self._db.execute(
            "UPDATE media_upload_sessions SET status = 'expired' WHERE id = ?",
            (session_id,),
        )

    def _cleanup_session(self, session_id: str):
        """Clean up session and temp files."""
        row = self._db.fetch_one(
            "SELECT temp_path FROM media_upload_sessions WHERE id = ?", (session_id,)
        )

        if row:
            temp_path = row["temp_path"] if isinstance(row, dict) else row[0]
            try:
                confined = self._confine_temp_path(temp_path)
            except (HardeningViolation, RuntimeError):
                confined = None
            if confined and os.path.exists(confined):
                try:
                    os.unlink(confined)
                except Exception as e:
                    logger.warning(f"Failed to delete temp file: {e}")

        self._db.execute(
            "DELETE FROM media_upload_sessions WHERE id = ?", (session_id,)
        )

    def cleanup_expired(self) -> int:
        """Clean up expired sessions. Returns count of cleaned sessions.

        The due set is bounded and keyset-ordered so one maintenance tick can
        never materialise an unbounded number of expired rows. Each delete is
        guarded on the snapshot ``expires_at < now AND status = ? AND
        updated_at = ?`` so two workers sweeping the same batch cannot both
        count (or delete) the same row: the second worker's guarded delete
        simply affects zero rows.

        Sibling-refresh guard: the SELECT above is only a hint. Every worker
        runs this sweep against the same shared table, and a sibling can
        refresh a due session after the snapshot -- a chunk-progress write
        bumps ``updated_at``, completion flips ``status`` to ``completed``,
        and redemption flips it to ``redeeming`` (all without touching
        ``expires_at``, so the old ``expires_at``-only guard still matched).
        The old sweep also unlinked the temp file BEFORE its batched delete,
        so a just-refreshed session lost its assembled bytes even though its
        row survived. Each row is therefore deleted with its snapshot
        status/revision restated, and the temp file is unlinked only after
        this sweep's guarded delete provably won the row (strict rowcount;
        an unreportable count fails closed and touches nothing). A refreshed
        row is simply re-selected by a later pass once it is due again.
        """
        now = int(time.time() * 1000)

        rows = self._db.fetch_all(
            "SELECT id, temp_path, status, updated_at "
            "FROM media_upload_sessions "
            "WHERE expires_at < ? ORDER BY expires_at ASC LIMIT ?",
            (now, _SWEEP_BATCH_SIZE),
        )
        if not rows:
            return 0

        count = 0
        for row in rows:
            if isinstance(row, dict):
                session_id = row.get("id")
                temp_path = row.get("temp_path")
                status = row.get("status")
                updated_at = row.get("updated_at")
            else:
                try:
                    session_id, temp_path, status, updated_at = (
                        row[0],
                        row[1],
                        row[2],
                        row[3],
                    )
                except (TypeError, IndexError, KeyError):
                    continue
            # Fail closed on a malformed snapshot: binding a laundered
            # status/revision could delete a different worker's live session.
            if (
                session_id is None
                or not isinstance(status, str)
                or isinstance(updated_at, bool)
                or not isinstance(updated_at, int)
            ):
                continue

            cursor = self._db.execute(
                "DELETE FROM media_upload_sessions "
                "WHERE id = ? AND expires_at < ? AND status = ? AND updated_at = ?",
                (session_id, now, status, updated_at),
            )
            rowcount = getattr(cursor, "rowcount", None)
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                continue
            count += 1

            # Only the worker whose guarded delete removed the row may
            # unlink its temp file; a sibling-refreshed row keeps its bytes.
            try:
                confined = self._confine_temp_path(temp_path)
            except (HardeningViolation, RuntimeError):
                confined = None

            if confined and os.path.exists(confined):
                try:
                    os.unlink(confined)
                except OSError as unlink_error:
                    logger.debug(f"chunked upload temp unlink failed: {unlink_error}")

        if count > 0:
            logger.info(f"Cleaned up {count} expired upload sessions")

        return count

    def get_user_sessions(
        self, user_id: int, limit: int = MAX_USER_SESSIONS
    ) -> List[UploadSession]:
        """Get a bounded page of the user's active sessions.

        ``limit`` is clamped to :data:`MAX_USER_SESSIONS` so a single listing
        can never grow without bound, regardless of how many sessions an
        account has accumulated.
        """
        safe_limit = bounded_int(limit, "limit", minimum=1, maximum=MAX_USER_SESSIONS)
        now = int(time.time() * 1000)

        rows = self._db.fetch_all(
            """SELECT id, user_id, filename, content_type, total_size, chunk_size,
                      total_chunks, uploaded_chunks, uploaded_bytes, status,
                      created_at, updated_at, expires_at, temp_path, checksum
               FROM media_upload_sessions
               WHERE user_id = ? AND expires_at > ? AND status NOT IN ('completed', 'expired')
               ORDER BY created_at DESC LIMIT ?""",
            (user_id, now, safe_limit),
        )

        sessions = []
        for row in rows:
            if isinstance(row, dict):
                sessions.append(
                    UploadSession(
                        id=row["id"],
                        user_id=row["user_id"],
                        filename=row["filename"],
                        content_type=row["content_type"],
                        total_size=row["total_size"],
                        chunk_size=row["chunk_size"],
                        total_chunks=row["total_chunks"],
                        uploaded_chunks=row["uploaded_chunks"],
                        uploaded_bytes=row["uploaded_bytes"],
                        status=UploadSessionStatus(row["status"]),
                        created_at=row["created_at"],
                        updated_at=row["updated_at"],
                        expires_at=row["expires_at"],
                        temp_path=row["temp_path"],
                        checksum=row["checksum"],
                    )
                )
            else:
                # Positional rows (raw cursors / tuple-returning adapters).
                # Without this branch every row was dropped and the method
                # silently reported "no active sessions" for a user that has
                # them -- ``get_session`` above already handles both shapes
                # against these same columns, in this same order.
                sessions.append(
                    UploadSession(
                        id=row[0],
                        user_id=row[1],
                        filename=row[2],
                        content_type=row[3],
                        total_size=row[4],
                        chunk_size=row[5],
                        total_chunks=row[6],
                        uploaded_chunks=row[7],
                        uploaded_bytes=row[8],
                        status=UploadSessionStatus(row[9]),
                        created_at=row[10],
                        updated_at=row[11],
                        expires_at=row[12],
                        temp_path=row[13],
                        checksum=row[14],
                    )
                )

        return sessions
