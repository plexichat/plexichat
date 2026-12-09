"""
Attachment repository - Data access for message attachments.
"""

import zlib
from typing import Any, Dict, List, Optional

from ..models import Attachment
from .base import BaseRepository, as_signed_int4
from src.core.base import SnowflakeID
from src.utils.encryption import decrypt_data

# Bound bulk write batches so one request cannot hold an unbounded in-memory
# list or exceed SQLite/Postgres bind-parameter limits. Matches the sibling
# repositories' chunk size.
_MAX_BULK_CHUNK = 500

# Dedicated PostgreSQL advisory-lock namespace for the per-message attachment
# count quota (distinct from the bookmark quota's 'BOKM' and every other lock
# namespace in the tree), so this quota can never block or be confused with an
# unrelated advisory-lock holder.
_ATTACHMENT_QUOTA_LOCK_NAMESPACE = 0x41545443  # 'ATTC'

# Stored filenames form the right-hand side of a ``LIKE '%' || filename``
# suffix match when a URL-only attachment reference is canonicalised. Media
# filenames are attacker-influenced (upload sanitisation preserves ``_``), so
# the column value must be escaped in SQL -- backslash first -- or ``a_b.png``
# becomes a pattern matching ``axb.png`` and a legacy ``%`` name matches
# arbitrary middles. ``replace`` exists on both engines; pair with
# ``ESCAPE '\'`` at each use.
_LIKE_ESCAPED_FILENAME = (
    "replace(replace(replace(filename, '\\', '\\\\'), '%', '\\%'), '_', '\\_')"
)

# One statement re-checks the per-message attachment cap at the instant of the
# insert. The old flow ran a ``SELECT COUNT(*)`` quota check in the service and
# only then issued a separate bare INSERT; two concurrent callers could both
# read a below-cap count and both insert, pushing the message past
# ``max_attachments_per_message`` (a TOCTOU cap bypass of the same class already
# fixed for bookmarks, sticker packs, soundboard sounds and custom emoji).
# The guard subquery sees the table state *before* the new row exists, so exactly
# the callers that still fit get a row and ``rowcount == 0`` is an authoritative
# "limit reached" signal. SQLite serialises this single statement with its write
# lock; PostgreSQL needs the advisory xact lock in ``create_within_quota``
# because READ COMMITTED would let two statements both see a stale count.
_ATOMIC_ATTACHMENT_INSERT_SQL = """
INSERT INTO msg_attachments
    (id, message_id, filename, content_type, size, url, url_encrypted,
     created_at, metadata, checksum)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (
    SELECT COUNT(*) FROM msg_attachments
    WHERE message_id = ? AND deleted = 0
) < ?
"""


class AttachmentRepository(BaseRepository[Attachment]):
    """Repository for attachment data access."""

    def create(
        self,
        att_id: SnowflakeID,
        message_id: SnowflakeID,
        filename: str,
        content_type: str,
        size: int,
        url: str,
        created_at: int,
        url_encrypted: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        checksum: Optional[str] = None,
        auto_commit: bool = True,
    ) -> None:
        """Create a new attachment."""
        metadata = self._reject_locked_media_reference(
            metadata, checksum, filename, url, url_encrypted
        )
        self._execute(
            """INSERT INTO msg_attachments 
               (id, message_id, filename, content_type, size, url, url_encrypted, created_at, metadata, checksum)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                att_id,
                message_id,
                filename,
                content_type,
                size,
                url,
                url_encrypted,
                created_at,
                self._json_dumps(metadata),
                checksum,
            ),
            auto_commit=auto_commit,
        )

    @staticmethod
    def _quota_lock_key(message_id: SnowflakeID) -> tuple:
        """Two-int PostgreSQL advisory key: (namespace, hashed message id).

        The 32-bit CRC keeps the key inside ``pg_advisory_xact_lock(int4,
        int4)``'s two-argument keyspace. A collision between two message ids
        only causes harmless extra serialization, never a quota bypass.
        """
        return (
            _ATTACHMENT_QUOTA_LOCK_NAMESPACE,
            as_signed_int4(zlib.crc32(str(message_id).encode("utf-8"))),
        )

    def create_within_quota(
        self,
        att_id: SnowflakeID,
        message_id: SnowflakeID,
        filename: str,
        content_type: str,
        size: int,
        url: str,
        created_at: int,
        max_count: int,
        url_encrypted: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        checksum: Optional[str] = None,
    ) -> int:
        """Insert an attachment only while the message is below ``max_count``.

        Returns the number of rows written: 1 on success, 0 when the atomic
        count guard rejected the row (the cap was already reached at insert
        time). The service relies on ``rowcount == 0`` as an authoritative
        "limit reached" signal so a stale advisory count can never push a
        message over its quota.
        """
        metadata = self._reject_locked_media_reference(
            metadata, checksum, filename, url, url_encrypted
        )
        params = (
            att_id,
            message_id,
            filename,
            content_type,
            size,
            url,
            url_encrypted,
            created_at,
            self._json_dumps(metadata),
            checksum,
            message_id,
            max_count,
        )
        if getattr(self._db, "type", None) == "postgres":
            # PostgreSQL READ COMMITTED gives each statement a fresh snapshot,
            # so two concurrent guarded INSERTs could both observe a below-cap
            # count. Serialize per message with a transaction-scoped advisory
            # lock: the second caller blocks until the first commits and then
            # re-counts against the committed row.
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    self._quota_lock_key(message_id),
                )
                cursor = self._db.execute(_ATOMIC_ATTACHMENT_INSERT_SQL, params)
                rowcount = getattr(cursor, "rowcount", 0)
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
            return int(rowcount or 0)
        cursor = self._db.execute(_ATOMIC_ATTACHMENT_INSERT_SQL, params)
        return int(getattr(cursor, "rowcount", 0) or 0)

    def create_bulk(
        self,
        attachments: List[Dict[str, Any]],
        auto_commit: bool = True,
    ) -> None:
        """Create multiple attachments in batch.

        The old loop issued one ``INSERT`` (and statement round-trip) per
        attachment, so a multi-attachment message grew linearly in row count.
        The rows are now folded into bounded ``executemany`` chunks: N
        statements become ``ceil(N / _MAX_BULK_CHUNK)`` calls. The SQL text,
        column order, plain (non-``OR IGNORE``) conflict semantics, optional
        field handling and the explicit transaction boundary are unchanged --
        a duplicate primary key still raises and rolls the whole batch back.
        """
        if not attachments:
            return
        normalized_attachments = []
        for attachment in attachments:
            normalized = dict(attachment)
            normalized["metadata"] = self._reject_locked_media_reference(
                attachment.get("metadata"),
                attachment.get("checksum"),
                attachment.get("filename"),
                attachment.get("url"),
                attachment.get("url_encrypted"),
            )
            normalized_attachments.append(normalized)
        # Only start transaction if not already in one
        in_trans = getattr(self._db, "in_transaction", False)
        if not in_trans:
            self.begin_transaction()

        query = """INSERT INTO msg_attachments 
                   (id, message_id, filename, content_type, size, url, url_encrypted, created_at, metadata, checksum)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
        try:
            for start in range(0, len(normalized_attachments), _MAX_BULK_CHUNK):
                chunk = normalized_attachments[start : start + _MAX_BULK_CHUNK]
                data = [
                    (
                        att["id"],
                        att["message_id"],
                        att["filename"],
                        att["content_type"],
                        att["size"],
                        att["url"],
                        att.get("url_encrypted"),
                        att["created_at"],
                        self._json_dumps(att.get("metadata")),
                        att.get("checksum"),
                    )
                    for att in chunk
                ]
                self._db.execute_many(query, data, auto_commit=False)
            if auto_commit and not in_trans:
                self.commit()
        except Exception:
            if not in_trans:
                self.rollback()
            raise

    def _reject_locked_media_reference(
        self,
        metadata: Optional[Dict[str, Any]],
        checksum: Optional[str],
        filename: Optional[str] = None,
        url: Optional[str] = None,
        url_encrypted: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Reject and canonicalize attachment media references.

        Media uploads already expose ``file_id`` metadata. Preserve that
        canonical reference when callers only provide a URL (including an
        encrypted URL), so later deletion checks do not depend on decrypting
        arbitrary historical ciphertext in SQL.
        """
        candidates = []
        explicit_ids = set()
        canonical_metadata = dict(metadata) if isinstance(metadata, dict) else {}
        if isinstance(metadata, dict):
            for key in ("media_file_id", "file_id"):
                value = metadata.get(key)
                if value is not None and str(value).isdigit():
                    explicit_ids.add(int(value))
                    candidates.append(int(value))
        if not candidates and checksum:
            row = self._db.fetch_one(
                "SELECT id FROM media_files WHERE checksum = ? AND deleted = 0",
                (checksum,),
            )
            if row:
                candidates.append(int(row["id"]))
        if not candidates and filename:
            rows = self._db.fetch_all(
                "SELECT id FROM media_files WHERE filename = ? AND deleted = 0",
                (str(filename),),
            )
            candidates.extend(int(row["id"]) for row in rows)
        candidate_urls = [str(url)] if url else []
        if url_encrypted:
            try:
                decrypted_url = decrypt_data(url_encrypted)
            except Exception as exc:
                raise ValueError("Encrypted attachment URL is invalid") from exc
            candidate_urls.append(str(decrypted_url))
        for candidate_url in candidate_urls:
            rows = self._db.fetch_all(
                "SELECT id, filename FROM media_files WHERE ? LIKE '%' || "
                + _LIKE_ESCAPED_FILENAME
                + " ESCAPE '\\'",
                (candidate_url,),
            )
            candidates.extend(int(row["id"]) for row in rows)
            if self._db.table_exists("media_file_deletion_tombstones"):
                tombstones = self._db.fetch_all(
                    "SELECT media_file_id FROM media_file_deletion_tombstones "
                    "WHERE ? LIKE '%' || "
                    + _LIKE_ESCAPED_FILENAME
                    + " ESCAPE '\\'",
                    (candidate_url,),
                )
                candidates.extend(int(row["media_file_id"]) for row in tombstones)
        distinct_candidates = set(candidates)
        if explicit_ids and not explicit_ids.issuperset(distinct_candidates):
            raise ValueError("Attachment media references do not agree")
        for file_id in distinct_candidates:
            # Reference writers participate in the same row-lock protocol as
            # permanent deletion. PostgreSQL blocks here until the deleter
            # commits/rolls back; SQLite's writer lock provides the equivalent
            # serialization. The lock-table check then handles the committed
            # tombstone for both drivers.
            media_query = "SELECT deleted FROM media_files WHERE id = ?"
            if getattr(self._db, "type", "sqlite") == "postgres":
                media_query += " FOR UPDATE"
            media_row = self._db.fetch_one(media_query, (file_id,))
            if not media_row or bool(media_row.get("deleted", 0)):
                raise ValueError("Media object is unavailable")
            canonical_metadata.setdefault("file_id", int(file_id))
            locked = self._db.fetch_one(
                "SELECT 1 FROM media_file_deletion_locks WHERE media_file_id = ?",
                (file_id,),
            )
            if locked:
                raise ValueError("Media object is being permanently deleted")
        return canonical_metadata or None

    def get_by_id(self, att_id: SnowflakeID) -> Optional[Dict[str, Any]]:
        """Get attachment by ID."""
        return self._fetch_one(
            "SELECT * FROM msg_attachments WHERE id = ? AND deleted = 0",
            (att_id,),
        )

    def get_by_message(self, message_id: SnowflakeID) -> List[Dict[str, Any]]:
        """Get all attachments for a message."""
        return self._fetch_all(
            "SELECT * FROM msg_attachments WHERE message_id = ? AND deleted = 0",
            (message_id,),
        )

    def get_batch_by_messages(
        self, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, List[Attachment]]:
        """Get attachments for multiple messages (batch operation)."""
        if not message_ids:
            return {}

        in_clause, params = self._build_in_clause(message_ids)
        rows = self._fetch_all(
            f"SELECT * FROM msg_attachments WHERE message_id IN {in_clause} AND deleted = 0",
            params,
        )

        result: Dict[SnowflakeID, List[Attachment]] = {mid: [] for mid in message_ids}
        for row in rows:
            att = self.row_to_model(row)
            result[att.message_id].append(att)

        return result

    def count_by_message(self, message_id: SnowflakeID) -> int:
        """Count attachments for a message."""
        row = self._fetch_one(
            "SELECT COUNT(*) as cnt FROM msg_attachments WHERE message_id = ? AND deleted = 0",
            (message_id,),
        )
        return row["cnt"] if row else 0

    def soft_delete(self, att_id: SnowflakeID, auto_commit: bool = True) -> None:
        """Soft delete an attachment."""
        self._execute(
            "UPDATE msg_attachments SET deleted = 1 WHERE id = ?",
            (att_id,),
            auto_commit=auto_commit,
        )

    def row_to_model(self, row: Dict[str, Any]) -> Attachment:
        """Convert database row to Attachment model."""
        url = row["url"]

        # Decrypt if encrypted
        if row["url_encrypted"] and url == "[encrypted]":
            try:
                url = decrypt_data(row["url_encrypted"])
            except Exception:
                url = "[decryption failed]"

        return Attachment(
            id=row["id"],
            message_id=row["message_id"],
            filename=row["filename"],
            content_type=row["content_type"],
            size=row["size"],
            url=url,
            url_encrypted=row["url_encrypted"],
            created_at=row["created_at"],
            metadata=self._json_loads(row["metadata"]) if row["metadata"] else None,
            checksum=row.get("checksum"),
            deleted=bool(row["deleted"]),
        )
