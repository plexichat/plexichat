"""
Message status repository - Data access for delivery/read status.
"""

from typing import Any, Dict, List, Optional

from ..models import MessageStatus, MessageStatusType
from .base import BaseRepository
from src.core.base import SnowflakeID
from src.utils.encryption import generate_snowflake_id

# BEFORE: a bulk ack with 100 channels issued one INSERT executemany per
# channel and an unbounded parameter list per call. AFTER: every batched
# status write is split into bounded chunks so a single request can never
# blow the SQLite/Postgres parameter ceiling or spike memory.
_MAX_BULK_CHUNK = 500

# int64 extremes used to normalise an absent range bound in
# ``batch_mark_read_bulk``. ``(r.up_to_id IS NULL OR m.id <= r.up_to_id)``
# reads the same as a plain comparison but the planner cannot derive an index
# constraint from an OR: every bulk ack fell back to scanning each
# conversation's whole history and discarded the already-read prefix in
# Python. Substituting the extreme keeps the predicate a plain
# ``id <= ? / id > ?`` range (message ids are int64 snowflakes), so the
# ``(conversation_id, id, deleted)`` index bounds the scan to the unread
# window on both SQLite and PostgreSQL.
_MAX_MESSAGE_ID_BOUND = (1 << 63) - 1
_MIN_MESSAGE_ID_BOUND = -(1 << 63)


def _iter_chunks(items: List[Any], size: int = _MAX_BULK_CHUNK):
    """Yield bounded slices of ``items``."""
    for start in range(0, len(items), size):
        yield items[start : start + size]


class MessageStatusRepository(BaseRepository[MessageStatus]):
    """Repository for message status data access."""

    def create(
        self,
        status_id: SnowflakeID,
        message_id: SnowflakeID,
        user_id: SnowflakeID,
        status: MessageStatusType,
        timestamp: int,
        auto_commit: bool = True,
    ) -> None:
        """Create a new message status entry."""
        self._execute(
            """INSERT INTO msg_message_status (id, message_id, user_id, status, timestamp)
               VALUES (?, ?, ?, ?, ?)""",
            (status_id, message_id, user_id, status.value, timestamp),
            auto_commit=auto_commit,
        )

    def get_by_message_and_user(
        self, message_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Dict[str, Any]]:
        """Get status for a specific message and user."""
        return self._fetch_one(
            "SELECT * FROM msg_message_status WHERE message_id = ? AND user_id = ?",
            (message_id, user_id),
        )

    def get_all_by_message(self, message_id: SnowflakeID) -> List[Dict[str, Any]]:
        """Get all status entries for a message."""
        return self._fetch_all(
            "SELECT * FROM msg_message_status WHERE message_id = ? ORDER BY timestamp",
            (message_id,),
        )

    def update_status(
        self,
        message_id: SnowflakeID,
        user_id: SnowflakeID,
        status: MessageStatusType,
        timestamp: int,
        auto_commit: bool = True,
    ) -> None:
        """Update existing status entry."""
        self._execute(
            "UPDATE msg_message_status SET status = ?, timestamp = ? WHERE message_id = ? AND user_id = ?",
            (status.value, timestamp, message_id, user_id),
            auto_commit=auto_commit,
        )

    def get_batch_for_user(
        self, user_id: SnowflakeID, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, MessageStatusType]:
        """Get status for multiple messages for a user (batch operation)."""
        if not message_ids:
            return {}

        in_clause, params = self._build_in_clause(message_ids)
        rows = self._fetch_all(
            "SELECT message_id, status FROM msg_message_status WHERE user_id = ? AND message_id IN {ids}".format(
                ids=in_clause
            ),
            (user_id,) + params,
        )
        return {row["message_id"]: MessageStatusType(row["status"]) for row in rows}

    def get_read_receipts_enabled(
        self, conversation_ids: List[SnowflakeID]
    ) -> Dict[int, bool]:
        """Resolve the public-read-receipt flag for many channels at once.

        ``mark_read_bulk`` used to call ``servers.get_channel(conv, user)``
        once per conversation just to read this single boolean. That helper
        re-checks server membership and ``channels.view`` on every call, so an
        N-channel bulk ack paid an O(N) authz/DB fan-out on top of the batched
        status work. The flag itself lives on ``srv_channels``, so one bounded
        ``IN`` query is enough.

        Only rows that exist (and are not deleted) are returned; the caller
        defaults every missing conversation to ``True``, matching the legacy
        ``get_channel`` fallback for DMs and channels the caller cannot see.
        No user id is bound here: this is a non-authoritative config read, and
        the bulk caller has already gated every conversation through the
        fail-closed participation check before reaching this method. Ids are
        strictly int-typed (``bool`` is never a channel id) so a malformed
        value cannot be laundered into a real channel by ``int()`` coercion --
        it is simply left to the caller's ``True`` default.
        """
        unique: List[int] = []
        seen = set()
        for raw in conversation_ids:
            if type(raw) is not int or raw in seen:
                continue
            seen.add(raw)
            unique.append(raw)
        if not unique:
            return {}

        result: Dict[int, bool] = {}
        for chunk in _iter_chunks(unique):
            in_clause, params = self._build_in_clause(chunk)
            rows = self._fetch_all(
                "SELECT id, read_receipts_enabled FROM srv_channels "
                f"WHERE deleted = 0 AND id IN {in_clause}",
                tuple(params),
            )
            for row in rows:
                result[int(row["id"])] = bool(row.get("read_receipts_enabled", True))
        return result

    def get_batch_counts(
        self, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, Dict[str, int]]:
        """Get delivery and read counts for multiple messages (batch operation)."""
        if not message_ids:
            return {}

        in_clause, params = self._build_in_clause(message_ids)
        rows = self._fetch_all(
            f"""SELECT message_id,
                       COUNT(CASE WHEN status IN ('delivered', 'read') THEN 1 END) as delivery_count,
                       COUNT(CASE WHEN status = 'read' THEN 1 END) as read_count
                FROM msg_message_status 
                WHERE message_id IN {in_clause}
                GROUP BY message_id""",
            params,
        )
        return {
            row["message_id"]: {
                "delivery_count": row["delivery_count"],
                "read_count": row["read_count"],
            }
            for row in rows
        }

    def batch_mark_delivered(
        self,
        user_id: SnowflakeID,
        message_ids: List[SnowflakeID],
        timestamp: int,
        auto_commit: bool = True,
    ) -> int:
        """Mark multiple messages as delivered in batch."""
        if not message_ids:
            return 0

        # SECURITY: Use execute_many for true batch performance
        data = []
        for mid in message_ids:
            data.append(
                (
                    generate_snowflake_id(),  # Generate unique ID for each status record
                    mid,
                    user_id,
                    MessageStatusType.DELIVERED.value,
                    timestamp,
                )
            )

        for chunk in _iter_chunks(data):
            self._db.execute_many(
                """INSERT INTO msg_message_status (id, message_id, user_id, status, timestamp)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT (message_id, user_id)
                   DO UPDATE SET
                       status = CASE
                           WHEN msg_message_status.status != 'read' THEN EXCLUDED.status
                           ELSE msg_message_status.status
                       END,
                       timestamp = CASE
                           WHEN msg_message_status.status != 'read' THEN EXCLUDED.timestamp
                           ELSE msg_message_status.timestamp
                       END""",
                chunk,
                auto_commit=auto_commit,
            )

        return len(message_ids)

    def batch_mark_read(
        self,
        user_id: SnowflakeID,
        conversation_id: SnowflakeID,
        up_to_message_id: Optional[SnowflakeID],
        timestamp: int,
        auto_commit: bool = True,
        start_from_id: Optional[SnowflakeID] = None,
    ) -> int:
        """Mark messages as read in batch.

        The participant's ``joined_at`` bounds the scan from below, mirroring
        the unread-count predicate (``m.created_at >= p.joined_at``): a late
        joiner (``last_read_message_id`` still NULL, so the caller passes no
        ``start_from_id``) otherwise selected and wrote a read-status row for
        every message in the conversation's entire history, including the
        pre-join backlog the unread badge never counted. The LEFT JOIN keeps
        direct repository callers without a participant row on the legacy
        unbounded behaviour instead of silently marking nothing.
        """
        # 1. Find all messages in the conversation that need marking (not by user, not deleted)
        query = (
            "SELECT m.id FROM msg_messages m "
            "LEFT JOIN msg_participants p "
            "ON p.conversation_id = m.conversation_id AND p.user_id = ? "
            "WHERE m.conversation_id = ? AND m.author_id != ? AND m.deleted = 0 "
            "AND (p.joined_at IS NULL OR m.created_at >= p.joined_at)"
        )
        params: List[Any] = [user_id, conversation_id, user_id]

        if up_to_message_id:
            query += " AND m.id <= ?"
            params.append(up_to_message_id)

        if start_from_id:
            query += " AND m.id > ?"
            params.append(start_from_id)

        msg_rows = self._fetch_all(query, tuple(params))
        if not msg_rows:
            return 0

        message_ids = [row["id"] for row in msg_rows]

        # 2. SECURITY: Use execute_many for true batch performance
        data = []
        for mid in message_ids:
            data.append(
                (
                    generate_snowflake_id(),  # Generate unique ID for each status record
                    mid,
                    user_id,
                    MessageStatusType.READ.value,
                    timestamp,
                )
            )

        for chunk in _iter_chunks(data):
            self._db.execute_many(
                """INSERT INTO msg_message_status (id, message_id, user_id, status, timestamp)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT (message_id, user_id)
                   DO UPDATE SET status = EXCLUDED.status, timestamp = EXCLUDED.timestamp
                   WHERE msg_message_status.status != 'read'""",
                chunk,
                auto_commit=auto_commit,
            )

        return len(message_ids)

    def batch_mark_read_bulk(
        self,
        user_id: SnowflakeID,
        ranges: List[tuple],
        timestamp: int,
        auto_commit: bool = True,
    ) -> Dict[SnowflakeID, int]:
        """Mark read across several conversations in a bounded number of round trips.

        ``ranges`` holds ``(conversation_id, up_to_id, start_from_id)`` triples.
        One CTE query resolves every message to mark across all channels and a
        single chunked ``executemany`` performs all the writes, instead of the
        per-channel SELECT + INSERT pair the old bulk route triggered. The
        participant ``joined_at`` lower bound applies here too (see
        ``batch_mark_read``) so a late joiner's first bulk ack does not scan
        or write read receipts for the pre-join history of every channel.
        Optional per-range bounds are bound as int64 extremes rather than
        ``NULL`` so the id predicates stay an indexable range (see
        ``_MAX_MESSAGE_ID_BOUND``).
        """
        counts: Dict[SnowflakeID, int] = {conv: 0 for conv, _, _ in ranges}
        if not ranges:
            return counts

        for chunk in _iter_chunks(ranges, size=_MAX_BULK_CHUNK // 3):
            values = ",".join("(?, ?, ?)" for _ in chunk)
            rows = self._fetch_all(
                f"""WITH receipt_ranges(conversation_id, up_to_id, start_from_id) AS (
                        VALUES {values}
                    )
                    SELECT m.conversation_id, m.id
                    FROM receipt_ranges r
                    JOIN msg_messages m
                      ON m.conversation_id = r.conversation_id
                     AND m.id <= r.up_to_id
                     AND m.id > r.start_from_id
                    LEFT JOIN msg_participants p
                      ON p.conversation_id = r.conversation_id AND p.user_id = ?
                    WHERE m.author_id != ? AND m.deleted = 0
                      AND (p.joined_at IS NULL OR m.created_at >= p.joined_at)""",
                tuple(
                    param
                    for conv, up_to, start in chunk
                    for param in (
                        conv,
                        _MAX_MESSAGE_ID_BOUND if up_to is None else up_to,
                        _MIN_MESSAGE_ID_BOUND if start is None else start,
                    )
                )
                + (user_id, user_id),
            )
            if not rows:
                continue
            data = [
                (generate_snowflake_id(), row["id"], user_id, "read", timestamp)
                for row in rows
            ]
            for write_chunk in _iter_chunks(data):
                self._db.execute_many(
                    """INSERT INTO msg_message_status (id, message_id, user_id, status, timestamp)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT (message_id, user_id)
                       DO UPDATE SET status = EXCLUDED.status, timestamp = EXCLUDED.timestamp
                       WHERE msg_message_status.status != 'read'""",
                    write_chunk,
                    auto_commit=auto_commit,
                )
            for row in rows:
                counts[row["conversation_id"]] += 1
        return counts

    # Unread counts used to guard the read position with
    # ``(p.last_read_message_id IS NULL OR m.id > p.last_read_message_id)``.
    # The planner cannot derive an index constraint from an OR, so it fell
    # back to the ``(conversation_id, created_at)`` index and walked each
    # conversation's whole history from ``joined_at``, discarding the
    # already-read prefix row by row -- the exact defect
    # ``batch_mark_read_bulk`` had. ``COALESCE(last_read_message_id, ?)`` with
    # the int64 minimum keeps the predicate a plain ``m.id > ?`` range, so
    # ``(conversation_id, id, deleted)`` bounds the count to the unread window
    # (both SQLite and PostgreSQL accept the parameter inside COALESCE; a
    # NULL read position means "everything is unread", which the minimum
    # reproduces for every snowflake id).
    def get_unread_count(
        self, user_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> int:
        """Get unread count for a single conversation."""
        row = self._fetch_one(
            """SELECT COUNT(m.id) as unread_count
               FROM msg_participants p
               LEFT JOIN msg_messages m ON m.conversation_id = p.conversation_id
               WHERE p.user_id = ? AND p.conversation_id = ?
               AND m.author_id != ? AND m.deleted = 0
               AND m.message_type != 'system'
               AND m.id > COALESCE(p.last_read_message_id, ?)
               AND m.created_at >= p.joined_at""",
            (user_id, conversation_id, user_id, _MIN_MESSAGE_ID_BOUND),
        )
        return row["unread_count"] if row else 0

    def get_all_unread_counts(self, user_id: SnowflakeID) -> Dict[SnowflakeID, int]:
        """Get unread counts for all user's conversations."""
        rows = self._fetch_all(
            """SELECT p.conversation_id, COUNT(m.id) as unread_count
               FROM msg_participants p
               LEFT JOIN msg_messages m ON m.conversation_id = p.conversation_id
               WHERE p.user_id = ? 
               AND m.author_id != ? AND m.deleted = 0
               AND m.message_type != 'system'
               AND m.id > COALESCE(p.last_read_message_id, ?)
               AND m.created_at >= p.joined_at
               GROUP BY p.conversation_id""",
            (user_id, user_id, _MIN_MESSAGE_ID_BOUND),
        )
        return {row["conversation_id"]: row["unread_count"] for row in rows}

    def get_reader_ids(self, message_id: SnowflakeID) -> List[SnowflakeID]:
        """Get IDs of users who have read a message."""
        rows = self._fetch_all(
            "SELECT user_id FROM msg_message_status WHERE message_id = ? AND status = 'read' ORDER BY timestamp ASC",
            (message_id,),
        )
        return [row["user_id"] for row in rows]

    def get_batch_reader_ids(
        self, message_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, List[SnowflakeID]]:
        """Get IDs of users who have read messages (batch)."""
        if not message_ids:
            return {}

        in_clause, params = self._build_in_clause(message_ids)
        rows = self._fetch_all(
            f"SELECT message_id, user_id FROM msg_message_status WHERE message_id IN {in_clause} AND status = 'read' ORDER BY timestamp ASC",
            params,
        )

        result: Dict[SnowflakeID, List[SnowflakeID]] = {mid: [] for mid in message_ids}
        for row in rows:
            result[row["message_id"]].append(row["user_id"])
        return result

    def row_to_model(self, row: Dict[str, Any]) -> MessageStatus:
        """Convert database row to MessageStatus model."""
        return MessageStatus(
            id=row["id"],
            message_id=row["message_id"],
            user_id=row["user_id"],
            status=MessageStatusType(row["status"]),
            timestamp=row["timestamp"],
        )
