"""
Message repository - Data access for messages.
"""

import re
import time
from typing import Any, Dict, List, Optional

from src.core.database import cached, invalidate_pattern
from ..models import Message, MessageType
from ..pagination import MessageCursor, MessagePage
from .base import BaseRepository
from src.core.base import SnowflakeID
from src.utils.encryption import decrypt_message, is_message_encrypted, decrypt_data

_MAX_SEARCH_TOKENS = 64
# Bound bulk write batches so one replacement cannot exceed SQLite/Postgres
# bind-parameter limits or hold an unbounded in-memory batch. Matches the
# sibling repositories' chunk size.
_MAX_BULK_CHUNK = 500
# Ceiling for a single conversation-history fetch. The channel-list service
# already caps its pages at 100; the only caller that legitimately needs
# more is transcript export, whose documented/configured ceiling is 10,000
# (``max_messages_per_export``). Bounding the SQL LIMIT here stops a
# negative limit (SQLite ``LIMIT -1`` = unlimited) or an arbitrarily large
# one from turning one history read into a full-conversation dump, whoever
# passes it in -- the service clamp alone is bypassed by the export path,
# which forwards the config value straight through.
_MAX_CONVERSATION_FETCH = 10_000
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")


def tokenize_search_words(text: str) -> List[str]:
    """Split text into lowercased, de-duplicated search words (max 64).

    Matches the tokenization used at write time so read-side queries line up
    with the stored blind indexes.
    """
    seen: set = set()
    tokens: List[str] = []
    for word in _TOKEN_RE.findall(text.lower()):
        if word not in seen:
            seen.add(word)
            tokens.append(word)
            if len(tokens) >= _MAX_SEARCH_TOKENS:
                break
    return tokens


def _escape_like(text: str) -> str:
    """Escape LIKE wildcards so user input matches literally."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class MessageRepository(BaseRepository[Message]):
    """Repository for message data access."""

    def create(
        self,
        msg_id: SnowflakeID,
        conversation_id: SnowflakeID,
        author_id: SnowflakeID,
        content: str,
        message_type: MessageType,
        created_at: int,
        reply_to_id: Optional[SnowflakeID] = None,
        content_encrypted: Optional[str] = None,
        content_index: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        webhook_id: Optional[SnowflakeID] = None,
        ratchet_interval_id: Optional[SnowflakeID] = None,
        auto_commit: bool = True,
    ) -> None:
        """Create a new message."""
        if created_at is None:
            created_at = int(time.time() * 1000)
        message_type_value = (
            message_type.value
            if isinstance(message_type, MessageType)
            else str(message_type)
        )
        self._execute(
            """INSERT INTO msg_messages 
               (id, conversation_id, author_id, content, content_encrypted, content_index, message_type, 
                created_at, updated_at, reply_to_id, metadata, webhook_id, ratchet_interval_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                msg_id,
                conversation_id,
                author_id,
                content,
                content_encrypted,
                content_index,
                message_type_value,
                created_at,
                created_at,
                reply_to_id,
                self._json_dumps(metadata),
                webhook_id,
                ratchet_interval_id,
            ),
            auto_commit=auto_commit,
        )
        self.invalidate_conversation_cache(conversation_id)

    def get_by_id(self, msg_id: SnowflakeID) -> Optional[Dict[str, Any]]:
        """Get message by ID."""
        return self._fetch_one(
            "SELECT * FROM msg_messages WHERE id = ?",
            (msg_id,),
        )

    def get_batch_by_ids(self, msg_ids: List[SnowflakeID]) -> List[Dict[str, Any]]:
        """Get multiple messages by ID (deduplicated, bounded IN chunks).

        Callers hand this an arbitrary id list (the status/reader batch
        services forward their request ids straight through), so one
        ``IN (?,?,...)`` statement could exceed the SQLite/PostgreSQL
        bind-parameter ceiling. Split into ``_MAX_BULK_CHUNK`` slices: the
        union of the per-chunk rows is the same result set as the single
        statement because every id belongs to exactly one chunk.

        Duplicate ids are collapsed first (order of first appearance kept),
        matching ``Database.fetch_many_by_ids`` and the SQL ``IN`` semantics
        inside a single chunk: a repeated id used to bind a second parameter
        and could return the same row twice once it crossed a chunk boundary.
        """
        if not msg_ids:
            return []
        unique_ids: List[SnowflakeID] = []
        seen = set()
        for msg_id in msg_ids:
            if msg_id in seen:
                continue
            seen.add(msg_id)
            unique_ids.append(msg_id)
        rows: List[Dict[str, Any]] = []
        for start in range(0, len(unique_ids), _MAX_BULK_CHUNK):
            chunk = unique_ids[start : start + _MAX_BULK_CHUNK]
            in_clause, params = self._build_in_clause(chunk)
            rows.extend(
                self._fetch_all(
                    "SELECT * FROM msg_messages WHERE id IN {ids}".format(
                        ids=in_clause
                    ),
                    params,
                )
            )
        return rows

    @cached(ttl=60, prefix="messages_list", single_flight=True)
    def get_by_conversation(
        self,
        conversation_id: SnowflakeID,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        after_id: Optional[SnowflakeID] = None,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        ascending: bool = False,
    ) -> List[Dict[str, Any]]:
        """Get messages from a conversation with cursor pagination.

        Deleted messages are included so clients can render the
        'Message deleted by user' tombstone. The ``deleted`` column drives
        rendering; clients filter/display based on it.

        ``from_ts``/``to_ts`` are optional inclusive epoch-millisecond
        bounds on ``created_at``; ``ascending`` selects chronological order
        for the uncursored (no ``before_id``/``after_id``) query. The row
        count is always bounded: ``limit`` is clamped into
        ``[0, _MAX_CONVERSATION_FETCH]`` below.
        """
        # Clamp at the repository boundary (mirrors the pin/edit-history
        # repositories): SQLite treats LIMIT -1 as unlimited, and a huge
        # positive limit materializes the whole conversation. A bogus
        # limit type fails closed to an empty page instead of raising.
        try:
            limit = int(limit)
        except (TypeError, ValueError, OverflowError):
            limit = 0
        limit = max(0, min(limit, _MAX_CONVERSATION_FETCH))

        query = "SELECT * FROM msg_messages WHERE conversation_id = ?"
        params: List[Any] = [conversation_id]

        if from_ts is not None:
            query += " AND created_at >= ?"
            params.append(from_ts)
        if to_ts is not None:
            query += " AND created_at <= ?"
            params.append(to_ts)

        if before_id:
            query += " AND id < ?"
            params.append(before_id)
            query += " ORDER BY id DESC"
        elif after_id:
            query += " AND id > ?"
            params.append(after_id)
            query += " ORDER BY id ASC"
        elif ascending:
            query += " ORDER BY id ASC"
        else:
            query += " ORDER BY id DESC"

        query += " LIMIT ?"
        params.append(limit)

        return self._fetch_all(query, tuple(params))

    def get_by_conversation_page(
        self,
        conversation_id: SnowflakeID,
        limit: int = 50,
        cursor: Optional[str] = None,
        ascending: bool = False,
    ) -> MessagePage:
        """Return one keyset page and the cursor for the following page.

        Unlike an OFFSET, the range predicate (``id < ?`` / ``id > ?``) is an
        index seek on the message primary key, so page cost does not grow with
        page depth. One extra row is fetched purely to compute ``has_more`` and
        ``next_cursor``; it is never returned to the caller.

        The opaque cursor carries both the anchor id and the direction, so a
        client paging backwards (the common channel-scroll case) cannot be
        tricked into a forward scan by a stale token.
        """
        limit = max(0, min(int(limit), 100))
        if limit == 0:
            return MessagePage(items=[], next_cursor=None, has_more=False)

        direction, cursor_id = MessageCursor.decode(cursor)
        query = "SELECT * FROM msg_messages WHERE conversation_id = ?"
        params: List[Any] = [conversation_id]

        if cursor_id is not None and direction == "before":
            query += " AND id < ?"
            params.append(cursor_id)
            descending = True
        elif cursor_id is not None and direction == "after":
            query += " AND id > ?"
            params.append(cursor_id)
            descending = False
        else:
            descending = not ascending

        query += " ORDER BY id " + ("DESC" if descending else "ASC")
        query += " LIMIT ?"
        params.append(limit + 1)

        rows = self._fetch_all(query, tuple(params))
        has_more = len(rows) > limit
        items = rows[:limit]
        next_cursor = None
        if has_more and items:
            next_cursor = MessageCursor.encode(
                "before" if descending else "after", items[-1]["id"]
            )
        return MessagePage(items=items, next_cursor=next_cursor, has_more=has_more)

    def _get_conv_id(self, msg_id: SnowflakeID) -> Optional[SnowflakeID]:
        """Get conversation ID for a message."""
        row = self._fetch_one(
            "SELECT conversation_id FROM msg_messages WHERE id = ?", (msg_id,)
        )
        return row["conversation_id"] if row else None

    def search(
        self,
        conversation_id: SnowflakeID,
        search_query: str,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        after_id: Optional[SnowflakeID] = None,
    ) -> List[Dict[str, Any]]:
        """Search messages in a conversation.

        Plaintext messages match via ``content LIKE``; encrypted messages match
        via the per-token blind indexes written at send/edit time, so substring
        search keeps working without exposing plaintext to the query. Falls back
        to plaintext-only matching on databases that predate the token table.
        """
        query_text = (search_query or "").strip()
        if not query_text:
            return []
        like_pattern = f"%{_escape_like(query_text)}%"

        from src.utils.encryption import blind_index_scope_key, blind_index_with_key

        # The per-scope BLAKE2b subkey is invariant across every token of this
        # query. Derive it once and reuse it instead of paying one keyed hash
        # per search word.
        index_key = blind_index_scope_key("message_content")
        token_indexes = [
            blind_index_with_key(token, index_key)
            for token in tokenize_search_words(query_text)
        ]

        if token_indexes:
            # One EXISTS probe per distinct query token. The previous shape
            # counted DISTINCT matching tokens for every candidate message
            # (``COUNT(DISTINCT token_index) = N``); with only the global
            # ``token_index`` index to drive that count, each candidate
            # rescanned every message sharing a token -- O(candidates x
            # postings) per search. An EXISTS probe is served by the
            # (message_id, position) primary key, so a candidate reads only
            # its own handful of token rows.
            unique_indexes = list(dict.fromkeys(token_indexes))
            match_clause = (
                "  m.content LIKE ? ESCAPE '\\' "
                "  OR ("
                + " AND ".join(
                    "EXISTS(SELECT 1 FROM msg_message_tokens t "
                    "WHERE t.message_id = m.id AND t.token_index = ?)"
                    for _ in unique_indexes
                )
                + ")"
            )
            params: List[Any] = [
                conversation_id,
                like_pattern,
                *unique_indexes,
            ]
            try:
                return self._search_matching(
                    conversation_id, match_clause, params, limit, before_id, after_id
                )
            except Exception as match_error:
                # Older databases without msg_message_tokens: fall back to
                # plaintext-only matching rather than failing the search.
                import utils.logger as logger

                logger.debug(
                    f"token search unavailable, using plaintext: {match_error}"
                )

        match_clause = "  m.content LIKE ? ESCAPE '\\'"
        params = [conversation_id, like_pattern]
        return self._search_matching(
            conversation_id, match_clause, params, limit, before_id, after_id
        )

    def _search_matching(
        self,
        conversation_id: SnowflakeID,
        match_clause: str,
        params: List[Any],
        limit: int,
        before_id: Optional[SnowflakeID],
        after_id: Optional[SnowflakeID],
    ) -> List[Dict[str, Any]]:
        """Run a search query with shared ordering/pagination, ``m`` aliased."""
        query = (
            "SELECT m.* FROM msg_messages m "
            "WHERE m.conversation_id = ? AND m.deleted = 0 AND (" + match_clause + ")"
        )
        bound: List[Any] = list(params)
        if before_id:
            query += " AND m.id < ?"
            bound.append(before_id)
            query += " ORDER BY m.id DESC"
        elif after_id:
            query += " AND m.id > ?"
            bound.append(after_id)
            query += " ORDER BY m.id ASC"
        else:
            query += " ORDER BY m.id DESC"
        query += " LIMIT ?"
        bound.append(limit)
        return self._fetch_all(query, tuple(bound))

    def content_token_indexes(self, content: str) -> List[str]:
        """Blind-index each searchable word of plaintext content."""
        from src.utils.encryption import blind_index_scope_key, blind_index_with_key

        # All tokens share one scope, so the scope subkey is computed once per
        # message rather than once per word. The per-token hash (and therefore
        # the stored index and its security binding) is unchanged.
        index_key = blind_index_scope_key("message_content")
        return [
            blind_index_with_key(token, index_key)
            for token in tokenize_search_words(content)
        ]

    def set_content_tokens(
        self,
        msg_id: SnowflakeID,
        token_indexes: List[str],
        auto_commit: bool = True,
    ) -> None:
        """Replace the per-token search blind indexes for a message.

        The old loop issued one ``INSERT OR IGNORE`` per token, so a long
        message paid N statement round-trips on every send/edit. The inserts
        are now folded into bounded ``executemany`` chunks: N statements become
        ``ceil(N / _MAX_BULK_CHUNK)`` calls. The preceding DELETE, SQL text,
        column order, ``OR IGNORE`` conflict handling, position numbering and
        the caller-chosen ``auto_commit`` boundary are all unchanged.
        """
        self._execute(
            "DELETE FROM msg_message_tokens WHERE message_id = ?",
            (msg_id,),
            auto_commit=auto_commit,
        )
        query = (
            "INSERT OR IGNORE INTO msg_message_tokens "
            "(message_id, token_index, position) VALUES (?, ?, ?)"
        )
        for start in range(0, len(token_indexes), _MAX_BULK_CHUNK):
            chunk = token_indexes[start : start + _MAX_BULK_CHUNK]
            data = [
                (msg_id, token_index, start + position)
                for position, token_index in enumerate(chunk)
            ]
            self._db.execute_many(query, data, auto_commit=auto_commit)

    def update_content(
        self,
        msg_id: SnowflakeID,
        content: str,
        updated_at: int,
        content_index: Optional[str] = None,
        auto_commit: bool = True,
        mark_edited: bool = True,
    ) -> bool:
        """Update message content (edit).

        Returns ``True`` when the stored content actually changed.

        Concurrency semantics remain last-write-wins (no version token is
        enforced), but the write is no longer destructive for no-op edits:
        when the new content equals the stored content the legacy
        ``content_encrypted`` ciphertext is PRESERVED and the ``edited``
        flag is not raised. Callers can additionally suppress the edited
        flag entirely (system operations such as AutoMod tombstoning pass
        ``mark_edited=False``) so system rewrites never masquerade as user
        edits. When the edited flag IS raised, ``edited_at`` is stamped
        with ``updated_at`` so consumers see the real edit time instead of
        silently falling back to a generic last-updated timestamp.
        """
        cid = self._get_conv_id(msg_id)
        existing = self._fetch_one(
            "SELECT content, updated_at, edited_at FROM msg_messages WHERE id = ?",
            (msg_id,),
        )
        content_changed = existing is None or existing["content"] != content
        # Monotonic revision guarantee: the optimistic-lock token is the
        # stored ``edited_at``/``updated_at`` (ms). A rewrite that lands in
        # the SAME millisecond as the prior revision would leave the token
        # unchanged and a stale client token would be accepted as fresh.
        # Bump the revision to strictly exceed any prior value instead —
        # every accepted edit must advance the token.
        if existing is not None:
            prior_revision = max(
                int(existing.get("updated_at") or 0),
                int(existing.get("edited_at") or 0),
            )
            if updated_at <= prior_revision:
                updated_at = prior_revision + 1
        raise_edited = 1 if (content_changed and mark_edited) else 0
        self._execute(
            """UPDATE msg_messages
               SET content = ?,
                   content_encrypted = CASE WHEN ? THEN NULL ELSE content_encrypted END,
                   content_index = ?,
                   updated_at = ?,
                   edited = CASE WHEN ? THEN 1 ELSE edited END,
                   edited_at = CASE WHEN ? THEN ? ELSE edited_at END
               WHERE id = ?""",
            (
                content,
                raise_edited,
                content_index,
                updated_at,
                raise_edited,
                raise_edited,
                updated_at,
                msg_id,
            ),
            auto_commit=auto_commit,
        )
        if cid:
            self.invalidate_conversation_cache(cid)
        return content_changed

    def update_content_if_revision(
        self,
        msg_id: SnowflakeID,
        expected_revision: int,
        content: str,
        updated_at: int,
        content_index: Optional[str] = None,
        mark_edited: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Atomically apply an edit only while the stored revision is unchanged.

        Compare-and-swap counterpart of :meth:`update_content`. The revision
        predicate is part of the single UPDATE, so two concurrent applications
        of the same edit cannot both win: the first advances the revision and
        the second fails the WHERE, failing closed before recording history or
        emitting a second MESSAGE_UPDATE.

        Returns the post-update row (``RETURNING *``) when the swap applied,
        else ``None``. The row is authoritative for the write that just landed,
        so callers hydrate from it instead of paying a follow-up ``SELECT *``
        reload (and the conversation-id probe that reload used to need).
        """
        existing = self._fetch_one(
            "SELECT content, updated_at, edited_at FROM msg_messages WHERE id = ?",
            (msg_id,),
        )
        if existing is None:
            return None
        content_changed = existing["content"] != content
        prior_revision = max(
            int(existing.get("updated_at") or 0),
            int(existing.get("edited_at") or 0),
        )
        if updated_at <= prior_revision:
            updated_at = prior_revision + 1
        raise_edited = 1 if (content_changed and mark_edited) else 0
        cursor = self._db.execute(
            """UPDATE msg_messages
               SET content = ?,
                   content_encrypted = CASE WHEN ? THEN NULL ELSE content_encrypted END,
                   content_index = ?,
                   updated_at = ?,
                   edited = CASE WHEN ? THEN 1 ELSE edited END,
                   edited_at = CASE WHEN ? THEN ? ELSE edited_at END
               WHERE id = ?
                 AND COALESCE(NULLIF(edited_at, 0), updated_at) = ?
                 AND COALESCE(deleted, 0) = 0
               RETURNING *""",
            (
                content,
                raise_edited,
                content_index,
                updated_at,
                raise_edited,
                raise_edited,
                updated_at,
                msg_id,
                int(expected_revision),
            ),
        )
        try:
            raw_rows = cursor.fetchall()
            columns = [column[0] for column in (cursor.description or [])]
        finally:
            try:
                close = getattr(cursor, "close", None)
                if callable(close):
                    close()
            finally:
                # A RETURNING statement keeps its pooled connection until the
                # rows are consumed (execution.execute skips the early release
                # for it), so hand it back explicitly, as the webhook claim does.
                release = getattr(self._db, "_release_conn", None)
                if callable(release):
                    release()
        if not raw_rows:
            return None
        row = raw_rows[0]
        updated = dict(row) if hasattr(row, "keys") else dict(zip(columns, row))
        cid = updated.get("conversation_id")
        if cid:
            self.invalidate_conversation_cache(cid)
        return updated

    def update_metadata(
        self,
        msg_id: SnowflakeID,
        metadata: Optional[Dict[str, Any]],
        updated_at: int,
        auto_commit: bool = True,
    ) -> None:
        cid = self._get_conv_id(msg_id)
        self._execute(
            "UPDATE msg_messages SET metadata = ?, updated_at = ? WHERE id = ?",
            (self._json_dumps(metadata), updated_at, msg_id),
            auto_commit=auto_commit,
        )
        if cid:
            self.invalidate_conversation_cache(cid)

    def soft_delete(
        self,
        msg_id: SnowflakeID,
        deleted_at: int,
        user_id: Optional[SnowflakeID] = None,
        auto_commit: bool = True,
    ) -> None:
        """Soft delete a message (rendered as 'Message deleted by user').

        The content is blanked and a ``deleted_by_user`` marker is stored in
        metadata. Rendering is driven by the ``deleted`` flag, never by the
        content text, so a user typing those words is not affected.
        """
        cid = self._get_conv_id(msg_id)
        existing_metadata = {}
        try:
            row = self._fetch_one(
                "SELECT metadata FROM msg_messages WHERE id = ?", (msg_id,)
            )
            if row and row.get("metadata"):
                existing_metadata = self._json_loads(row["metadata"]) or {}
        except Exception as metadata_error:
            import utils.logger as logger

            logger.debug(f"message metadata re-read failed: {metadata_error}")
        existing_metadata.update(
            {
                "deleted_by_user": True,
                "deleted_by": user_id,
                "deleted_at": deleted_at,
            }
        )
        self._execute(
            """UPDATE msg_messages
               SET deleted = 1, deleted_at = ?, content = '', content_encrypted = NULL,
                   content_index = NULL, metadata = ?, updated_at = ?
               WHERE id = ?""",
            (deleted_at, self._json_dumps(existing_metadata), deleted_at, msg_id),
            auto_commit=auto_commit,
        )
        if cid:
            self.invalidate_conversation_cache(cid)

    def hard_delete(self, msg_id: SnowflakeID, auto_commit: bool = True) -> None:
        """Hard delete a message."""
        cid = self._get_conv_id(msg_id)
        self._execute(
            "DELETE FROM msg_messages WHERE id = ?",
            (msg_id,),
            auto_commit=auto_commit,
        )
        if cid:
            self.invalidate_conversation_cache(cid)

    def exists_in_conversation(
        self, msg_id: SnowflakeID, conversation_id: SnowflakeID
    ) -> bool:
        """Check if message exists in conversation."""
        row = self._fetch_one(
            "SELECT conversation_id FROM msg_messages WHERE id = ? AND deleted = 0",
            (msg_id,),
        )
        return row is not None and row["conversation_id"] == conversation_id

    def get_max_id_in_conversation(
        self, conversation_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Get the maximum message ID in a conversation."""
        row = self._fetch_one(
            "SELECT MAX(id) as max_id FROM msg_messages WHERE conversation_id = ? AND deleted = 0",
            (conversation_id,),
        )
        return row["max_id"] if row else None

    def get_max_ids_in_conversations(
        self, conversation_ids: List[SnowflakeID]
    ) -> Dict[SnowflakeID, SnowflakeID]:
        """Resolve the latest message id for many conversations in one query.

        Used by the bulk read path so a 100-channel ack does not issue 100
        individual MAX(id) queries. Results are chunked to bound parameters.
        """
        result: Dict[SnowflakeID, SnowflakeID] = {}
        chunk_size = 500
        for start in range(0, len(conversation_ids), chunk_size):
            chunk = conversation_ids[start : start + chunk_size]
            in_clause, params = self._build_in_clause(chunk)
            rows = self._fetch_all(
                "SELECT conversation_id, MAX(id) AS max_id FROM msg_messages "
                f"WHERE conversation_id IN {in_clause} AND deleted = 0 "
                "GROUP BY conversation_id",
                params,
            )
            for row in rows:
                if row["max_id"] is not None:
                    result[row["conversation_id"]] = row["max_id"]
        return result

    def get_previous_id_in_conversation(
        self, conversation_id: SnowflakeID, message_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Get the greatest message ID below ``message_id`` in a conversation.

        Snowflake IDs are not sequential (successive IDs differ by ``1 << 22``
        per millisecond, not ``1``), so ``max_id - 1`` never addresses a real
        message. Query the actual predecessor instead.
        """
        row = self._fetch_one(
            "SELECT MAX(id) as prev_id FROM msg_messages WHERE conversation_id = ? AND id < ? AND deleted = 0",
            (conversation_id, message_id),
        )
        if not row:
            return None
        return row["prev_id"]

    def invalidate_conversation_cache(self, conversation_id: SnowflakeID) -> None:
        """Invalidate one conversation's caches, never numeric-prefix neighbours'.

        The old ``*messages_list:*{conversation_id}*`` and
        ``*messages_api:*{conversation_id}*`` globs used the id as a substring,
        so a write on conversation 42 also evicted every cached page whose id
        merely contained ``42`` (142, 420, ...): on a scaled fleet one message
        write forced a fleet-wide re-fetch of two hot namespaces. Anchor the id
        to whole ``:``-delimited segments, clear the real ``@cached`` row keys,
        and refuse ids carrying glob metacharacters.
        """
        from src.core.database.cache.session import _glob_safe_id

        cid = _glob_safe_id(conversation_id)
        if cid is None:
            from utils.logger import warning

            warning(
                "Refusing to build message cache invalidation pattern from "
                f"non-numeric conversation id {conversation_id!r}"
            )
            return

        # Bump the in-process render generation FIRST so a hot LRU page is
        # stale even if the Redis/Valkey pattern invalidation below fails.
        try:
            from ..render_generation import bump

            bump(conversation_id)
        except Exception:
            pass
        try:
            # Core repo rows: @cached(prefix="messages_list") keys the first
            # positional argument as ``int:<cid>`` (``str:<cid>`` for string
            # callers). Anchor the id so 42 cannot match 142/420.
            # HTTP rows: @cached(prefix="messages_api") carries the channel id
            # under ``channel_id:<type>:<cid>`` for user credentials and
            # ``channel_id=<cid>`` for bot credentials.
            patterns = (
                f"messages_list:int:{cid}:*",
                f"messages_list:str:{cid}:*",
                f"messages_api:*:channel_id:int:{cid}:*",
                f"messages_api:*:channel_id:str:{cid}:*",
                f"messages_api:*:channel_id={cid}:*",
            )
            total = 0
            for pattern in patterns:
                total += invalidate_pattern(pattern)
            if total > 0:
                from utils.logger import debug

                debug(
                    f"Invalidated {total} message cache keys for conversation {conversation_id}"
                )
        except Exception as e:
            from utils.logger import warning

            warning(f"Failed to invalidate message cache for {conversation_id}: {e}")

    def row_to_model(
        self,
        row: Dict[str, Any],
        pin_info: Optional[Dict[str, Any]] = None,
    ) -> Message:
        """Convert database row to Message model."""
        content = row["content"]

        # Decrypt if encrypted (new format with ENC: prefix)
        if is_message_encrypted(content):
            try:
                if content.startswith("ENC:3:"):
                    from src.utils.encryption.channel_ratchet import (
                        ratchet_encryption_licensed,
                    )

                    if not ratchet_encryption_licensed():
                        from utils.logger import warning

                        warning(
                            "MessageRepository._row_to_message: encountered "
                            "ENC:3: ratchet envelope for message %s but the "
                            "v3 channel ratchet is not licensed on this "
                            "instance (free tier or licence lacks "
                            "'channel_ratchet_encryption'). Returning a "
                            "sentinel; this is a licence-downgrade condition, "
                            "not a key corruption error.",
                            row.get("id"),
                        )
                        content = "[unsupported encryption version]"
                    else:
                        content = decrypt_message(
                            content,
                            row["id"],
                            conversation_id=row.get("conversation_id"),
                        )
                else:
                    content = decrypt_message(content, row["id"])
            except Exception:
                content = "[decryption failed]"
        # Legacy: decrypt from content_encrypted field
        elif row.get("content_encrypted") and content == "[encrypted]":
            try:
                content = decrypt_data(row["content_encrypted"])
            except Exception:
                content = "[decryption failed]"

        metadata = self._json_loads(row["metadata"]) if row.get("metadata") else None
        embeds = []
        if metadata and "embeds" in metadata:
            embeds = metadata["embeds"]

        return Message(
            id=row["id"],
            conversation_id=row["conversation_id"],
            author_id=row["author_id"],
            content=content,
            content_encrypted=row.get("content_encrypted"),
            message_type=MessageType(row.get("message_type", "text")),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            edited=bool(row.get("edited", False)),
            edited_at=row.get("edited_at"),
            deleted=bool(row.get("deleted", False)),
            deleted_at=row.get("deleted_at"),
            reply_to_id=row.get("reply_to_id"),
            pinned=pin_info is not None,
            pinned_at=pin_info["pinned_at"] if pin_info else None,
            pinned_by=pin_info["pinned_by"] if pin_info else None,
            metadata=metadata,
            embeds=embeds,
        )
