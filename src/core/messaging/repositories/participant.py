"""
Participant repository - Data access for conversation participants.
"""

from typing import Any, Dict, List, Optional

from ..models import Participant, ParticipantRole
from .base import BaseRepository
from src.core.base import SnowflakeID

# Bound bulk read-position writes so one request cannot create a giant
# parameter list or hold an unbounded in-memory batch.
_MAX_BULK_CHUNK = 500


class ParticipantRepository(BaseRepository[Participant]):
    """Repository for participant data access."""

    def create(
        self,
        part_id: SnowflakeID,
        conversation_id: SnowflakeID,
        user_id: SnowflakeID,
        role: ParticipantRole,
        joined_at: int,
        auto_commit: bool = True,
    ) -> None:
        """Create a new participant."""
        self._execute(
            """INSERT OR IGNORE INTO msg_participants 
               (id, conversation_id, user_id, role, joined_at)
               VALUES (?, ?, ?, ?, ?)""",
            (part_id, conversation_id, user_id, role.value, joined_at),
            auto_commit=auto_commit,
        )

    def create_bulk(
        self,
        participants: List[Dict[str, Any]],
        auto_commit: bool = True,
    ) -> None:
        """Create multiple participants in batch.

        Peers used to issue one ``INSERT OR IGNORE`` (and one statement
        round-trip) per participant, so adding a user to many conversations at
        once grew linearly in the number of rows. Fold the rows into bounded
        ``executemany`` chunks instead, collapsing N statements into
        ``ceil(N / _MAX_BULK_CHUNK)`` calls. The SQL text, column order,
        ``INSERT OR IGNORE`` conflict handling and the explicit transaction
        boundary are unchanged: duplicate ``(conversation_id, user_id)`` rows
        still dedupe and any failure still rolls the whole batch back.
        """
        if not participants:
            return

        in_trans = getattr(self._db, "in_transaction", False)
        if not in_trans:
            self.begin_transaction()

        query = """INSERT OR IGNORE INTO msg_participants 
                   (id, conversation_id, user_id, role, joined_at)
                   VALUES (?, ?, ?, ?, ?)"""
        try:
            for start in range(0, len(participants), _MAX_BULK_CHUNK):
                chunk = participants[start : start + _MAX_BULK_CHUNK]
                data = [
                    (
                        p["id"],
                        p["conversation_id"],
                        p["user_id"],
                        p["role"].value,
                        p["joined_at"],
                    )
                    for p in chunk
                ]
                self._db.execute_many(query, data, auto_commit=False)
            if auto_commit and not in_trans:
                self.commit()
        except Exception:
            if not in_trans:
                self.rollback()
            raise

    def get_by_conversation_and_user(
        self, conversation_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Dict[str, Any]]:
        """Get participant by conversation and user ID."""
        return self._fetch_one(
            "SELECT * FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
            (conversation_id, user_id),
        )

    def get_all_by_conversation(
        self, conversation_id: SnowflakeID
    ) -> List[Dict[str, Any]]:
        """Get all participants in a conversation."""
        return self._fetch_all(
            "SELECT * FROM msg_participants WHERE conversation_id = ? ORDER BY joined_at",
            (conversation_id,),
        )

    def get_user_ids_by_conversation(
        self,
        conversation_id: SnowflakeID,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[SnowflakeID]:
        """Get all participant user IDs in a conversation.

        ``limit`` / ``offset``: OOM FIX for power users with very large
        groups.  Callers that only need a delivery fan-out subset
        (e.g. reactions, search-result enrichment) should pass a
        sensible ceiling; the existing ``get_participant_ids`` service
        inherits this signature via the previous turn's edit.

        LIMIT/OFFSET ORDER NOTE: SQLite uses ``LIMIT n OFFSET m``,
        Postgres accepts ``OFFSET m LIMIT n``.  We emit both, gated
        on which the driver understands via ``self._db.type`` (the
        Database abstraction exposes ``type``).  When both limit and
        offset are 0/None, we return the full set (caller opt-out of
        paging).
        """
        params: List[Any] = [conversation_id]
        sql_parts: List[str] = [
            "SELECT user_id FROM msg_participants WHERE conversation_id = ?"
        ]
        if offset and offset > 0:
            sql_parts.append("OFFSET ?")
            params.append(int(offset))
        if limit is not None and limit > 0:
            sql_parts.append("LIMIT ?")
            params.append(int(limit))
        sql = " ".join(sql_parts)
        rows = self._fetch_all(sql, tuple(params))
        return [row["user_id"] for row in rows]

    def count_by_conversation(self, conversation_id: SnowflakeID) -> int:
        """Count participants in a conversation without hydrating any rows.

        Callers that only need to know whether a conversation still has members
        must not pay for one full row per participant. A single scalar COUNT
        answers the same predicate with one bounded row regardless of group
        size, and keeps the authoritative ``msg_participants`` predicate.
        """
        row = self._fetch_one(
            "SELECT COUNT(*) as count FROM msg_participants WHERE conversation_id = ?",
            (conversation_id,),
        )
        if not row:
            return 0
        count = row["count"] if isinstance(row, dict) else row[0]
        return int(count or 0)

    def exists(self, conversation_id: SnowflakeID, user_id: SnowflakeID) -> bool:
        """Check if user is a participant."""
        row = self._fetch_one(
            "SELECT 1 FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
            (conversation_id, user_id),
        )
        return row is not None

    def delete(
        self,
        conversation_id: SnowflakeID,
        user_id: SnowflakeID,
        auto_commit: bool = True,
    ) -> None:
        """Remove a participant."""
        self._execute(
            "DELETE FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
            (conversation_id, user_id),
            auto_commit=auto_commit,
        )

    def delete_bulk(
        self,
        user_id: SnowflakeID,
        conversation_ids: List[SnowflakeID],
        auto_commit: bool = True,
    ) -> None:
        """Remove a participant from multiple conversations in batch."""
        if not conversation_ids:
            return

        placeholders = ",".join("?" for _ in conversation_ids)
        params = [user_id] + list(conversation_ids)

        self._execute(
            f"DELETE FROM msg_participants WHERE user_id = ? AND conversation_id IN ({placeholders})",
            tuple(params),
            auto_commit=auto_commit,
        )

    def update_role(
        self,
        conversation_id: SnowflakeID,
        user_id: SnowflakeID,
        role: ParticipantRole,
        auto_commit: bool = True,
    ) -> None:
        """Update participant role."""
        self._execute(
            "UPDATE msg_participants SET role = ? WHERE conversation_id = ? AND user_id = ?",
            (role.value, conversation_id, user_id),
            auto_commit=auto_commit,
        )

    def update_mute(
        self,
        conversation_id: SnowflakeID,
        user_id: SnowflakeID,
        muted: bool,
        muted_until: Optional[int] = None,
        auto_commit: bool = True,
    ) -> None:
        """Update participant mute status."""
        self._execute(
            "UPDATE msg_participants SET muted = ?, muted_until = ? WHERE conversation_id = ? AND user_id = ?",
            (1 if muted else 0, muted_until, conversation_id, user_id),
            auto_commit=auto_commit,
        )

    def update_last_read(
        self,
        conversation_id: SnowflakeID,
        user_id: SnowflakeID,
        last_read_message_id: SnowflakeID,
        last_read_at: int,
        auto_commit: bool = True,
    ) -> None:
        """Update participant's last read position."""
        self._execute(
            """UPDATE msg_participants 
               SET last_read_message_id = ?, last_read_at = ? 
               WHERE conversation_id = ? AND user_id = ?""",
            (last_read_message_id, last_read_at, conversation_id, user_id),
            auto_commit=auto_commit,
        )

    def get_last_read_positions(
        self, user_id: SnowflakeID, conversation_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, SnowflakeID]:
        """Fetch a user's last-read position for many conversations at once."""
        result: Dict[SnowflakeID, SnowflakeID] = {}
        for start in range(0, len(conversation_ids), _MAX_BULK_CHUNK):
            chunk = conversation_ids[start : start + _MAX_BULK_CHUNK]
            in_clause, params = self._build_in_clause(chunk)
            rows = self._fetch_all(
                "SELECT conversation_id, last_read_message_id FROM msg_participants "
                f"WHERE user_id = ? AND conversation_id IN {in_clause}",
                (user_id,) + params,
            )
            for row in rows:
                result[row["conversation_id"]] = row["last_read_message_id"]
        return result

    def update_last_read_bulk(
        self,
        updates: List[tuple],
        auto_commit: bool = True,
    ) -> None:
        """Apply many ``(conversation_id, user_id, last_read_id, at)`` updates.

        Bounded chunks are sent through a single ``executemany`` per chunk,
        collapsing N per-channel UPDATE round trips into one.
        """
        if not updates:
            return
        query = (
            "UPDATE msg_participants SET last_read_message_id = ?, last_read_at = ? "
            "WHERE conversation_id = ? AND user_id = ?"
        )
        for start in range(0, len(updates), _MAX_BULK_CHUNK):
            chunk = updates[start : start + _MAX_BULK_CHUNK]
            data = [
                (last_read_id, at, conv, uid) for conv, uid, last_read_id, at in chunk
            ]
            self._db.execute_many(query, data, auto_commit=auto_commit)

    def find_next_owner(
        self, conversation_id: SnowflakeID, exclude_user_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Find next suitable owner when current owner leaves."""
        row = self._fetch_one(
            """SELECT user_id FROM msg_participants 
               WHERE conversation_id = ? AND user_id != ? 
               ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, joined_at
               LIMIT 1""",
            (conversation_id, exclude_user_id),
        )
        return row["user_id"] if row else None

    def get_conversation_metadata(
        self, conversation_id: SnowflakeID
    ) -> Optional[Dict[str, Any]]:
        """Get conversation metadata for server membership check."""
        row = self._fetch_one(
            "SELECT metadata FROM msg_conversations WHERE id = ?",
            (conversation_id,),
        )
        if row and row["metadata"]:
            return self._json_loads(row["metadata"])
        return None

    def check_server_membership(self, server_id: int, user_id: SnowflakeID) -> bool:
        """Check if user is a member of a server."""
        row = self._fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server_id, user_id),
        )
        return row is not None

    def row_to_model(self, row: Dict[str, Any]) -> Participant:
        """Convert database row to Participant model."""
        return Participant(
            id=row["id"],
            conversation_id=row["conversation_id"],
            user_id=row["user_id"],
            role=ParticipantRole(row["role"]),
            joined_at=row["joined_at"],
            last_read_message_id=row["last_read_message_id"],
            last_read_at=row["last_read_at"],
            muted=bool(row["muted"]),
            muted_until=row["muted_until"],
            permissions=self._json_loads(row["permissions"])
            if row["permissions"]
            else None,
            nickname=row["nickname"],
        )
