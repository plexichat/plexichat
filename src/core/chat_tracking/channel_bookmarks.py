"""Per-user channel shortcuts ("bookmark a channel") service.

A channel bookmark is a private, ordered shortcut to a server channel the
owner can view. Rows are keyed by ``(user_id, channel_id)`` so re-adding an
already bookmarked channel is idempotent and never reorders the list. Every
read re-verifies the channel through the servers module's authoritative
visibility gate (membership + ``channels.view``): a channel the caller can no
longer view is dropped from the response instead of leaking its name or
server. The list is capped per user, mirroring other bounded per-user
collections, and deleting an account or a channel cleans the rows up through
``src/core/erasure.py``.
"""

import time
from typing import Any, Dict, List, Optional

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

#: Hard ceiling on shortcuts per user. The sidebar renders every shortcut, so
#: an unbounded list would let one account mount unlimited rows on each
#: rebuild; 25 keeps the section useful without dominating the sidebar.
MAX_CHANNEL_BOOKMARKS_PER_USER = 25


class ChannelBookmarkLimitError(Exception):
    """The user already holds the maximum number of channel shortcuts."""


class ChannelBookmarkNotFoundError(Exception):
    """The channel does not exist or the caller cannot view it.

    Deliberately one error for both cases: the route maps it to a single 404
    so a shortcut attempt cannot probe channel existence.
    """


def _now_ms() -> int:
    return int(time.time() * 1000)


def _row_value(row: Any, key: str, index: int) -> Any:
    if isinstance(row, dict):
        return row.get(key)
    try:
        return row[index]
    except Exception:
        return None


def _channel_type_value(channel: Any) -> Optional[str]:
    value = getattr(channel, "channel_type", None)
    if value is None:
        return None
    return str(getattr(value, "value", value))


class ChannelBookmarkService:
    """Ordered, per-user shortcuts to viewable server channels."""

    MAX_CHANNEL_BOOKMARKS_PER_USER = MAX_CHANNEL_BOOKMARKS_PER_USER

    def __init__(self, db, servers_module=None):
        self._db = db
        self._servers = servers_module

    def _viewable_channel(self, user_id: int, channel_id: int) -> Any:
        """Return the channel when the caller can view it, else ``None``.

        ``get_channel`` is the same authoritative gate the channels API uses:
        it answers ``None`` for a missing channel and for a caller without
        membership/``channels.view``, so callers cannot tell the two apart.
        """
        if self._servers is None:
            return None
        try:
            return self._servers.get_channel(channel_id, user_id)
        except Exception as exc:
            logger.debug(f"channel bookmark view probe failed: {exc}")
            return None

    def _server_name(self, server_id: Any, user_id: int) -> Optional[str]:
        if self._servers is None or server_id is None:
            return None
        try:
            server = self._servers.get_server(server_id, user_id)
        except Exception:
            return None
        return getattr(server, "name", None) if server is not None else None

    def _serialize(
        self, row: Any, channel: Any, server_name: Optional[str]
    ) -> Dict[str, Any]:
        return {
            "channel_id": _row_value(row, "channel_id", 2),
            "position": _row_value(row, "position", 3),
            "created_at": _row_value(row, "created_at", 4),
            "name": getattr(channel, "name", None),
            "channel_type": _channel_type_value(channel),
            "server_id": getattr(channel, "server_id", None),
            "server_name": server_name,
        }

    def _existing(self, user_id: int, channel_id: int) -> Optional[Any]:
        return self._db.fetch_one(
            "SELECT * FROM user_channel_bookmarks WHERE user_id = ? AND channel_id = ?",
            (user_id, channel_id),
        )

    def _prune_deleted_channels(self, user_id: int) -> None:
        """Drop rows for channels that no longer exist at all.

        Only runs when the cap is already reached. A channel that merely
        became unviewable (role change, kick) keeps its shortcut so the owner
        gets it back when access returns; a deleted channel would otherwise
        occupy a cap slot forever with no way for the owner to remove it.
        """
        if self._servers is None:
            return
        rows = self._db.fetch_all(
            "SELECT channel_id FROM user_channel_bookmarks WHERE user_id = ?",
            (user_id,),
        )
        for row in rows or []:
            channel_id = _row_value(row, "channel_id", 0)
            try:
                if channel_id is not None and not self._servers.channel_exists(
                    channel_id
                ):
                    self._db.execute(
                        "DELETE FROM user_channel_bookmarks "
                        "WHERE user_id = ? AND channel_id = ?",
                        (user_id, channel_id),
                    )
            except Exception as exc:
                logger.debug(f"channel bookmark prune skipped: {exc}")

    def add_bookmark(self, user_id: int, channel_id: int) -> Dict[str, Any]:
        """Bookmark a channel the caller can view.

        Re-adding an existing shortcut is idempotent and keeps its position.
        Raises :class:`ChannelBookmarkNotFoundError` for a missing or
        unviewable channel and :class:`ChannelBookmarkLimitError` at the cap.
        """
        channel = self._viewable_channel(user_id, channel_id)
        if channel is None:
            raise ChannelBookmarkNotFoundError("Channel not found")

        existing = self._existing(user_id, channel_id)
        if existing is not None:
            return self._serialize(
                existing,
                channel,
                self._server_name(getattr(channel, "server_id", None), user_id),
            )

        count_row = self._db.fetch_one(
            "SELECT COUNT(*) AS count FROM user_channel_bookmarks WHERE user_id = ?",
            (user_id,),
        )
        count = int(_row_value(count_row, "count", 0) or 0) if count_row else 0
        if count >= self.MAX_CHANNEL_BOOKMARKS_PER_USER:
            self._prune_deleted_channels(user_id)
            count_row = self._db.fetch_one(
                "SELECT COUNT(*) AS count FROM user_channel_bookmarks WHERE user_id = ?",
                (user_id,),
            )
            count = int(_row_value(count_row, "count", 0) or 0) if count_row else 0
        if count >= self.MAX_CHANNEL_BOOKMARKS_PER_USER:
            raise ChannelBookmarkLimitError("Channel shortcut limit reached")

        position_row = self._db.fetch_one(
            "SELECT MAX(position) AS max_position FROM user_channel_bookmarks "
            "WHERE user_id = ?",
            (user_id,),
        )
        max_position = _row_value(position_row, "max_position", 0)
        try:
            position = int(max_position) + 1 if max_position is not None else 0
        except (TypeError, ValueError):
            position = 0

        bookmark_id = generate_snowflake_id()
        try:
            self._db.execute(
                "INSERT INTO user_channel_bookmarks "
                "(id, user_id, channel_id, position, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (bookmark_id, user_id, channel_id, position, _now_ms()),
            )
        except Exception:
            # A concurrent add of the same channel won the UNIQUE constraint.
            # Return the winner's row instead of failing the (idempotent) call.
            existing = self._existing(user_id, channel_id)
            if existing is None:
                raise
            return self._serialize(
                existing,
                channel,
                self._server_name(getattr(channel, "server_id", None), user_id),
            )
        logger.debug(f"User {user_id} bookmarked channel {channel_id}")
        row = self._existing(user_id, channel_id)
        return self._serialize(
            row or {},
            channel,
            self._server_name(getattr(channel, "server_id", None), user_id),
        )

    def list_bookmarks(self, user_id: int) -> List[Dict[str, Any]]:
        """List the caller's shortcuts in stored order, dropping unviewable ones.

        Rows are kept in the database when the channel is merely unviewable so
        access can be restored later; only the response is filtered. Channel
        names come from the servers module after the same live view check, so
        the list can never reveal a channel the caller cannot open.
        """
        rows = self._db.fetch_all(
            "SELECT * FROM user_channel_bookmarks WHERE user_id = ? "
            "ORDER BY position ASC, id ASC",
            (user_id,),
        )
        results: List[Dict[str, Any]] = []
        server_names: Dict[Any, Optional[str]] = {}
        for row in rows or []:
            channel_id = _row_value(row, "channel_id", 2)
            try:
                channel = self._viewable_channel(user_id, int(channel_id))
            except (TypeError, ValueError):
                channel = None
            if channel is None:
                continue
            server_id = getattr(channel, "server_id", None)
            if server_id not in server_names:
                server_names[server_id] = self._server_name(server_id, user_id)
            results.append(self._serialize(row, channel, server_names[server_id]))
        return results

    def remove_bookmark(self, user_id: int, channel_id: int) -> bool:
        """Delete one of the caller's own shortcuts; other users are untouched."""
        cursor = self._db.execute(
            "DELETE FROM user_channel_bookmarks WHERE user_id = ? AND channel_id = ?",
            (user_id, channel_id),
        )
        return bool(getattr(cursor, "rowcount", 0))
