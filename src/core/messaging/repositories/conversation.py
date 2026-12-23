"""
Conversation repository - Data access for conversations.
"""

import time
from typing import Any, Dict, List, Optional

from ..models import Conversation, ConversationType
from .base import BaseRepository
from src.core.base import SnowflakeID


class ConversationRepository(BaseRepository[Conversation]):
    """Repository for conversation data access."""

    def create(
        self,
        conv_id: SnowflakeID,
        conversation_type: ConversationType,
        created_at: int,
        name: Optional[str] = None,
        owner_id: Optional[SnowflakeID] = None,
        max_participants: int = 100,
        encrypted: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        auto_commit: bool = True,
    ) -> None:
        """Create a new conversation."""
        self._execute(
            """INSERT INTO msg_conversations 
               (id, conversation_type, name, owner_id, max_participants, 
                created_at, updated_at, encrypted, metadata)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                conv_id,
                conversation_type.value,
                name,
                owner_id,
                max_participants,
                created_at,
                created_at,
                1 if encrypted else 0,
                self._json_dumps(metadata),
            ),
            auto_commit=auto_commit,
        )

    def get_by_id(self, conv_id: SnowflakeID) -> Optional[Dict[str, Any]]:
        """Get conversation by ID with participant count."""
        return self._fetch_one(
            """SELECT c.*, 
                      (SELECT COUNT(*) FROM msg_participants WHERE conversation_id = c.id) as participant_count
               FROM msg_conversations c
               WHERE c.id = ? AND c.deleted = 0""",
            (conv_id,),
        )

    #: Bound for the ``id IN (...)`` list below so a whole server's channel
    #: conversations never cross the backend bind-variable ceiling.
    _BULK_READ_CHUNK = 256

    def get_by_ids(self, conv_ids) -> Dict[int, Dict[str, Any]]:
        """Bulk counterpart of :meth:`get_by_id` for whole-server fan-outs.

        Returns ``{conversation_id: row}`` for the live conversations among
        ``conv_ids``. Every chunk is one ``IN`` query instead of one point
        query per id, so the caller's statement count is independent of the
        number of ids. The projection is deliberately limited to the columns
        the DM-privacy gate reads (``id``, ``conversation_type``,
        ``metadata``): ``get_by_id``'s correlated participant count is not
        part of that decision and would re-run once per row inside the join
        write transaction.

        Only the same ``deleted = 0`` rows ``get_by_id`` returns are filed,
        keyed by the genuine integer row id. Ids that are not plain integers
        are skipped here; callers that must preserve their exact point-query
        semantics fall back to ``get_by_id`` for them.
        """
        unique = []
        seen = set()
        for value in conv_ids or ():
            try:
                cid = int(value)
            except (TypeError, ValueError):
                continue
            if cid in seen:
                continue
            seen.add(cid)
            unique.append(cid)
        out: Dict[int, Dict[str, Any]] = {}
        for start in range(0, len(unique), self._BULK_READ_CHUNK):
            chunk = unique[start : start + self._BULK_READ_CHUNK]
            in_clause, params = self._build_in_clause(chunk)
            rows = self._fetch_all(
                "SELECT id, conversation_type, metadata FROM msg_conversations "
                f"WHERE id IN {in_clause} AND deleted = 0",
                params,
            )
            for row in rows or ():
                try:
                    row_id = row["id"]
                except (KeyError, TypeError):
                    continue
                if type(row_id) is int:
                    out[row_id] = dict(row)
        return out

    def get_user_conversations(
        self,
        user_id: SnowflakeID,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        conversation_type: Optional[ConversationType] = None,
    ) -> List[Dict[str, Any]]:
        """Get conversations for a user with pagination."""
        # Participant count is a correlated COUNT over the page rows only
        # (idx_msg_participants_conv), mirroring get_by_id above. The old
        # LEFT JOIN (SELECT ... FROM msg_participants GROUP BY
        # conversation_id) aggregated EVERY conversation's participants in
        # the whole table on every list read, even though the user filter
        # and LIMIT clamp the result to at most one small page.
        query = """
            SELECT c.*,
                   (SELECT COUNT(*) FROM msg_participants WHERE conversation_id = c.id) AS participant_count
            FROM msg_conversations c
            INNER JOIN msg_participants p ON c.id = p.conversation_id
            WHERE p.user_id = ? AND c.deleted = 0
        """
        params: List[Any] = [user_id]

        if conversation_type:
            query += " AND c.conversation_type = ?"
            params.append(
                conversation_type.value
                if hasattr(conversation_type, "value")
                else conversation_type
            )

        if before_id:
            # The listing is ordered by last activity, not by id: the row a
            # cursor points at may have a small id but the newest activity (or
            # the reverse), and ``last_message_at`` is rewritten by whichever
            # worker delivers a message. Filtering on ``c.id < ?`` alone is a
            # boundary in a different order than the page, so an unseen
            # conversation with a larger id is skipped and an already-seen one
            # with a smaller id is repeated. Resolve the anchor row's sort key
            # under the SAME viewer predicate as the page (a cursor must never
            # position the boundary on somebody else's conversation) and
            # continue strictly after it in the (activity, id) order below.
            anchor = self._fetch_one(
                "SELECT COALESCE(a.last_message_at, a.created_at) AS sort_ts "
                "FROM msg_conversations a "
                "INNER JOIN msg_participants ap ON a.id = ap.conversation_id "
                "WHERE a.id = ? AND ap.user_id = ? AND a.deleted = 0 LIMIT 1",
                (before_id, user_id),
            )
            if anchor is None:
                # Stale/foreign cursor: fail closed instead of restarting the
                # listing (which would silently re-serve page one).
                return []
            query += (
                " AND (COALESCE(c.last_message_at, c.created_at) < ?"
                " OR (COALESCE(c.last_message_at, c.created_at) = ?"
                " AND c.id < ?))"
            )
            params.extend([anchor["sort_ts"], anchor["sort_ts"], before_id])

        # ``c.id`` is the tiebreaker: without it rows sharing a sort value
        # have no stable order between two page queries, so a page boundary
        # landing inside a tie can drop or repeat rows even with no writes.
        query += (
            " ORDER BY COALESCE(c.last_message_at, c.created_at) DESC, c.id DESC"
            " LIMIT ?"
        )
        params.append(limit)

        return self._fetch_all(query, tuple(params))

    def update(
        self,
        conv_id: SnowflakeID,
        updated_at: int,
        name: Optional[str] = None,
        max_participants: Optional[int] = None,
        last_message_id: Optional[SnowflakeID] = None,
        last_message_at: Optional[int] = None,
        auto_commit: bool = True,
    ) -> None:
        """Update conversation fields."""
        if updated_at is None:
            updated_at = last_message_at or int(time.time() * 1000)
        updates = ["updated_at = ?"]
        params: List[Any] = [updated_at]

        if name is not None:
            updates.append("name = ?")
            params.append(name)
        if max_participants is not None:
            updates.append("max_participants = ?")
            params.append(max_participants)
        if last_message_id is not None:
            updates.append("last_message_id = ?")
            params.append(last_message_id)
        if last_message_at is not None:
            updates.append("last_message_at = ?")
            params.append(last_message_at)

        params.append(conv_id)
        self._execute(
            f"UPDATE msg_conversations SET {', '.join(updates)} WHERE id = ?",
            tuple(params),
            auto_commit=auto_commit,
        )

    def soft_delete(
        self, conv_id: SnowflakeID, deleted_at: int, auto_commit: bool = True
    ) -> None:
        """Soft delete a conversation."""
        self._execute(
            "UPDATE msg_conversations SET deleted = 1, deleted_at = ? WHERE id = ?",
            (deleted_at, conv_id),
            auto_commit=auto_commit,
        )

    def soft_delete_if_owner(
        self,
        conv_id: SnowflakeID,
        deleted_at: int,
        owner_id: SnowflakeID,
        auto_commit: bool = True,
    ) -> int:
        """Soft delete only while the authoritative row still has this owner.

        The caller checked ownership against an earlier read. A concurrent
        transfer (or a concurrent soft delete) can land in that window, so
        the write itself re-asserts the predicate with a recomputed WHERE.
        ``rowcount == 0`` is authoritative "no longer authorized" and the
        caller must deny; never turn a lost CAS into a success.
        """
        query = (
            "UPDATE msg_conversations SET deleted = 1, deleted_at = ? "
            "WHERE id = ? AND deleted = 0 AND owner_id = ?"
        )
        params = (deleted_at, conv_id, int(owner_id))
        cursor = None
        try:
            if auto_commit:
                cursor = self._db.execute(query, params)
            else:
                cursor = self._db.execute(query, params, auto_commit=False)
            return getattr(cursor, "rowcount", 0) or 0
        finally:
            if cursor:
                cursor.close()

    def update_owner(
        self, conv_id: SnowflakeID, new_owner_id: SnowflakeID, auto_commit: bool = True
    ) -> None:
        """Update conversation owner."""
        self._execute(
            "UPDATE msg_conversations SET owner_id = ? WHERE id = ?",
            (new_owner_id, conv_id),
            auto_commit=auto_commit,
        )

    def get_dm_lookup(
        self, user1_id: SnowflakeID, user2_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Get existing DM conversation ID between two users."""
        u1, u2 = min(user1_id, user2_id), max(user1_id, user2_id)
        row = self._fetch_one(
            "SELECT conversation_id FROM msg_dm_lookup WHERE user1_id = ? AND user2_id = ?",
            (u1, u2),
        )
        return row["conversation_id"] if row else None

    def create_dm_lookup(
        self,
        lookup_id: SnowflakeID,
        user1_id: SnowflakeID,
        user2_id: SnowflakeID,
        conv_id: SnowflakeID,
        auto_commit: bool = True,
    ) -> None:
        """Create DM lookup entry."""
        u1, u2 = min(user1_id, user2_id), max(user1_id, user2_id)
        self._execute(
            "INSERT INTO msg_dm_lookup (id, user1_id, user2_id, conversation_id) VALUES (?, ?, ?, ?)",
            (lookup_id, u1, u2, conv_id),
            auto_commit=auto_commit,
        )

    def delete_dm_lookup(self, conv_id: SnowflakeID, auto_commit: bool = True) -> None:
        """Delete DM lookup entry."""
        self._execute(
            "DELETE FROM msg_dm_lookup WHERE conversation_id = ?",
            (conv_id,),
            auto_commit=auto_commit,
        )

    def get_notes_conversation(self, user_id: SnowflakeID) -> Optional[Dict[str, Any]]:
        """Get user's notes conversation."""
        return self._fetch_one(
            """SELECT c.id FROM msg_conversations c
               INNER JOIN msg_participants p ON c.id = p.conversation_id
               WHERE c.conversation_type = ? AND p.user_id = ? AND c.deleted = 0""",
            (ConversationType.NOTES.value, user_id),
        )

    def row_to_model(self, row: Dict[str, Any]) -> Conversation:
        """Convert database row to Conversation model."""
        participant_count = 0
        try:
            participant_count = row["participant_count"]
        except (KeyError, IndexError):
            pass

        return Conversation(
            id=row["id"],
            conversation_type=ConversationType(row["conversation_type"]),
            name=row["name"],
            owner_id=row["owner_id"],
            max_participants=row["max_participants"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            last_message_id=row["last_message_id"],
            last_message_at=row["last_message_at"],
            encrypted=bool(row["encrypted"]),
            deleted=bool(row["deleted"]),
            deleted_at=row["deleted_at"],
            participant_count=participant_count,
            metadata=self._json_loads(row["metadata"]) if row["metadata"] else None,
        )
