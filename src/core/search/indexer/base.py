"""
Base indexer - Abstract interface for search indexers.
"""

from abc import ABC, abstractmethod
import base64
import json
import math
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, field

from src.core.security.hardening import HardeningViolation, reject_control_characters

from ..models import (
    IndexedMessage,
    IndexedUser,
    IndexedServer,
    MessageSearchResult,
    UserSearchResult,
    ServerSearchResult,
)

# Search managers validate query length and result windows at their entry
# points, but indexers are directly callable (rebuilds, tests, internal
# callers) and every backend must stay safe on its own — the same defence the
# SQLite FTS5 indexer applies locally via ``_bounded_page`` and its query caps.
# A multi-KB needle burned CPU in MATCH/ILIKE/websearch planning and a huge
# (or negative) LIMIT turns a single search into a full-index read.
MAX_BACKEND_QUERY_CHARS = 256
MAX_BACKEND_RESULTS = 1000
MAX_BACKEND_OFFSET = 1_000_000


def bounded_query(query: Any) -> str:
    """Return a bounded string safe to hand to any search backend.

    Truncation keeps normal queries untouched while making sure a hostile
    caller cannot make the backend parse an arbitrarily large expression.

    Control characters are rejected here as well as at the manager/HTTP
    boundary. Indexers are directly callable (rebuilds, tests, internal
    callers), so every backend must fail closed on its own: the SQLite FTS5
    indexer already does this in ``_build_fts_query``, and a NUL in a bound
    Postgres string raises a driver error that turns a search into a 500.
    Refuse the whole class before the value reaches any backend.
    """
    return reject_control_characters(query, "search query")[:MAX_BACKEND_QUERY_CHARS]


def bounded_page(limit: Any, offset: Any) -> Tuple[int, int]:
    """Clamp LIMIT/OFFSET before they reach a search backend.

    A huge limit turns one request into a full-index dump; a negative limit
    reads as *unlimited* in SQLite and is rejected or ignored elsewhere.
    Non-finite floats are rejected outright rather than silently clamped, and
    bogus types fall back to conservative defaults.
    """
    for value, field_name in ((limit, "limit"), (offset, "offset")):
        if isinstance(value, float) and not math.isfinite(value):
            raise HardeningViolation(f"{field_name} must be a finite number")
    try:
        limit = int(limit)
    except (TypeError, ValueError, OverflowError):
        limit = 25
    try:
        offset = int(offset)
    except (TypeError, ValueError, OverflowError):
        offset = 0
    return (
        max(1, min(limit, MAX_BACKEND_RESULTS)),
        max(0, min(offset, MAX_BACKEND_OFFSET)),
    )


@dataclass
class IndexerConfig:
    """Configuration for search indexer."""

    batch_size: int = 100
    write_time_indexing: bool = True
    result_limit: int = 100
    highlight_pre_tag: str = "<mark>"
    highlight_post_tag: str = "</mark>"
    extra: Dict[str, Any] = field(default_factory=dict)


class BaseIndexer(ABC):
    """Abstract base class for search indexers."""

    def __init__(self, config: Optional[IndexerConfig] = None):
        self.config = config or IndexerConfig()

    @abstractmethod
    def initialize(self) -> bool:
        """
        Initialize the indexer and create necessary structures.

        Returns:
            True if initialization successful
        """
        raise NotImplementedError()

    @abstractmethod
    def close(self):
        """Close the indexer and release resources."""
        raise NotImplementedError()

    @abstractmethod
    def index_message(self, message: IndexedMessage) -> bool:
        """
        Index a single message.

        Args:
            message: Message to index

        Returns:
            True if indexed successfully
        """
        raise NotImplementedError()

    @abstractmethod
    def index_messages_batch(self, messages: List[IndexedMessage]) -> int:
        """
        Index multiple messages in batch.

        Args:
            messages: List of messages to index

        Returns:
            Number of messages indexed
        """
        raise NotImplementedError()

    @abstractmethod
    def remove_message(self, message_id: int) -> bool:
        """
        Remove a message from the index.

        Args:
            message_id: ID of message to remove

        Returns:
            True if removed successfully
        """
        raise NotImplementedError()

    def _batch_chunk_size(self) -> int:
        try:
            return max(1, int(self.config.batch_size))
        except (TypeError, ValueError, OverflowError):
            return 100

    def remove_messages_batch(self, message_ids: List[int]) -> int:
        """Remove many messages; backends override with a true batch call.

        The default keeps the ``remove_messages_batch`` contract available
        on every backend (stale-purge probes it with ``getattr``) while
        delegating to the per-message path. HTTP/DB backends override this
        to coalesce chunks into one request per chunk.
        """
        removed = 0
        seen = set()
        for message_id in message_ids or []:
            if message_id in seen:
                continue
            seen.add(message_id)
            try:
                if self.remove_message(message_id):
                    removed += 1
            except Exception:
                continue
        return removed

    @abstractmethod
    def update_message(self, message: IndexedMessage) -> bool:
        """
        Update an indexed message.

        Args:
            message: Updated message data

        Returns:
            True if updated successfully
        """
        raise NotImplementedError()

    @abstractmethod
    def search_messages(
        self,
        query: str,
        conversation_ids: Optional[List[int]] = None,
        server_ids: Optional[List[int]] = None,
        channel_ids: Optional[List[int]] = None,
        author_ids: Optional[List[int]] = None,
        limit: int = 25,
        offset: int = 0,
    ) -> List[MessageSearchResult]:
        """
        Search messages.

        Args:
            query: Search query
            conversation_ids: Filter by conversations
            server_ids: Filter by servers
            channel_ids: Filter by channels
            author_ids: Filter by authors
            limit: Maximum results
            offset: Offset for pagination

        Returns:
            List of search results
        """
        raise NotImplementedError()

    def search_messages_page(
        self,
        query: str,
        conversation_ids: Optional[List[int]] = None,
        server_ids: Optional[List[int]] = None,
        channel_ids: Optional[List[int]] = None,
        author_ids: Optional[List[int]] = None,
        limit: int = 25,
        cursor: Optional[str] = None,
    ) -> Tuple[List[MessageSearchResult], Optional[str]]:
        """
        Search messages with cursor pagination.

        Args:
            query: Search query
            conversation_ids: Filter by conversations
            server_ids: Filter by servers
            channel_ids: Filter by channels
            author_ids: Filter by authors
            limit: Maximum results
            cursor: Cursor for pagination

        Returns:
            Tuple of (results, next_cursor)
        """
        decoded = self._decode_offset_cursor(cursor, "msg")
        offset = decoded.get("offset", 0) if decoded else 0
        page_limit = max(1, int(limit))
        # One extra row decides whether a full page is the last page. Without
        # the lookahead a full final page still handed back a cursor, and
        # ``next_cursor: null`` is the documented end-of-results sentinel.
        fetch_limit = (
            page_limit + 1 if page_limit < MAX_BACKEND_RESULTS else page_limit
        )
        results = self.search_messages(
            query=query,
            conversation_ids=conversation_ids,
            server_ids=server_ids,
            channel_ids=channel_ids,
            author_ids=author_ids,
            limit=fetch_limit,
            offset=offset,
        )
        next_cursor = None
        if len(results) > page_limit:
            results = results[:page_limit]
            next_cursor = self._encode_offset_cursor("msg", offset + page_limit)
        return results, next_cursor

    @abstractmethod
    def index_user(self, user: IndexedUser) -> bool:
        """
        Index a user.

        Args:
            user: User to index

        Returns:
            True if indexed successfully
        """
        raise NotImplementedError()

    @abstractmethod
    def remove_user(self, user_id: int) -> bool:
        """
        Remove a user from the index.

        Args:
            user_id: ID of user to remove

        Returns:
            True if removed successfully
        """
        raise NotImplementedError()

    @abstractmethod
    def search_users(
        self,
        query: str,
        limit: int = 25,
        offset: int = 0,
    ) -> List[UserSearchResult]:
        """
        Search users.

        Args:
            query: Search query
            limit: Maximum results
            offset: Offset for pagination

        Returns:
            List of user search results
        """
        raise NotImplementedError()

    def search_users_page(
        self,
        query: str,
        limit: int = 25,
        cursor: Optional[str] = None,
    ) -> Tuple[List[UserSearchResult], Optional[str]]:
        """
        Search users with cursor pagination.

        Args:
            query: Search query
            limit: Maximum results
            cursor: Cursor for pagination

        Returns:
            Tuple of (results, next_cursor)
        """
        decoded = self._decode_offset_cursor(cursor, "usr")
        offset = decoded.get("offset", 0) if decoded else 0
        page_limit = max(1, int(limit))
        fetch_limit = (
            page_limit + 1 if page_limit < MAX_BACKEND_RESULTS else page_limit
        )
        results = self.search_users(query=query, limit=fetch_limit, offset=offset)
        next_cursor = None
        if len(results) > page_limit:
            results = results[:page_limit]
            next_cursor = self._encode_offset_cursor("usr", offset + page_limit)
        return results, next_cursor

    @abstractmethod
    def index_server(self, server: IndexedServer) -> bool:
        """
        Index a server.

        Args:
            server: Server to index

        Returns:
            True if indexed successfully
        """
        raise NotImplementedError()

    @abstractmethod
    def remove_server(self, server_id: int) -> bool:
        """
        Remove a server from the index.

        Args:
            server_id: ID of server to remove

        Returns:
            True if removed successfully
        """
        raise NotImplementedError()

    @abstractmethod
    def search_servers(
        self,
        query: str,
        category: Optional[str] = None,
        public_only: bool = True,
        limit: int = 25,
        offset: int = 0,
    ) -> List[ServerSearchResult]:
        """
        Search servers.

        Args:
            query: Search query
            category: Filter by category
            public_only: Only search public servers
            limit: Maximum results
            offset: Offset for pagination

        Returns:
            List of server search results
        """
        raise NotImplementedError()

    def search_servers_page(
        self,
        query: str,
        category: Optional[str] = None,
        public_only: bool = True,
        limit: int = 25,
        cursor: Optional[str] = None,
    ) -> Tuple[List[ServerSearchResult], Optional[str]]:
        """
        Search servers with cursor pagination.

        Args:
            query: Search query
            category: Filter by category
            public_only: Only search public servers
            limit: Maximum results
            cursor: Cursor for pagination

        Returns:
            Tuple of (results, next_cursor)
        """
        decoded = self._decode_offset_cursor(cursor, "srv")
        offset = decoded.get("offset", 0) if decoded else 0
        page_limit = max(1, int(limit))
        fetch_limit = (
            page_limit + 1 if page_limit < MAX_BACKEND_RESULTS else page_limit
        )
        results = self.search_servers(
            query=query,
            category=category,
            public_only=public_only,
            limit=fetch_limit,
            offset=offset,
        )
        next_cursor = None
        if len(results) > page_limit:
            results = results[:page_limit]
            next_cursor = self._encode_offset_cursor("srv", offset + page_limit)
        return results, next_cursor

    @abstractmethod
    def get_stats(self) -> Dict[str, Any]:
        """
        Get indexer statistics.

        Returns:
            Dict with stats (message_count, user_count, server_count, etc.)
        """
        raise NotImplementedError()

    def health_check(self) -> bool:
        """
        Check if indexer is healthy.

        Returns:
            True if healthy
        """
        try:
            self.get_stats()
            return True
        except Exception:
            return False

    def _encode_offset_cursor(self, kind: str, offset: int) -> str:
        payload = {"kind": kind, "offset": max(0, int(offset))}
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii")

    def _decode_offset_cursor(
        self,
        cursor: Optional[str],
        expected_kind: str,
    ) -> Optional[Dict[str, int]]:
        if not cursor:
            return None
        try:
            raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("kind") != expected_kind:
            return None
        try:
            # Cursors are plain base64 JSON (not signed), so ``offset`` is
            # caller-controlled. Clamp it at the trust boundary to the same
            # ceiling the backends enforce; otherwise a forged 2**62 offset
            # survives into the manager's page loop and forces a huge scan.
            offset = max(0, min(int(payload.get("offset", 0)), MAX_BACKEND_OFFSET))
        except (TypeError, ValueError, OverflowError):
            return None
        return {"offset": offset}

    def page_cursor_after(
        self,
        kind: str,
        cursor: Optional[str],
        examined_rows: int,
    ) -> Optional[str]:
        """Return a cursor positioned ``examined_rows`` rows past ``cursor``.

        Backends that page with an offset cursor can rebuild the cursor for
        any later offset, so a caller that fetched a larger window than it
        consumed can still hand back exactly the cursor a smaller page walk
        would have produced. Backends whose cursor is keyset-based (it names
        the last returned row) cannot synthesize an intermediate one and
        return ``None``; callers then keep the page-at-a-time walk.
        """
        decoded = self._decode_offset_cursor(cursor, kind)
        offset = decoded.get("offset", 0) if decoded else 0
        return self._encode_offset_cursor(kind, offset + max(0, int(examined_rows)))
