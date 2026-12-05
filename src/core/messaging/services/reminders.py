"""
User message-reminder service - per-user "remind me about this message" rows.

A reminder is private to its owner: it stores the message it points at, the
conversation (and, for server channels, the client-facing channel) the message
lives in, and the instant it becomes due. Creating one reuses the bookmark
service's exist-signal-free access gate (participant + live ``messages.read``
on the backing channel), and listing applies the same fail-closed view gate,
so a reminder can never reference or reveal a message its owner can no longer
read. Due-ness is computed at read time (``due_at <= now``) rather than stored,
so there is no background job to keep a flag in sync; delivering anything at
the due instant is a separate concern from this storage/list/dismiss slice.
"""

import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import utils.logger as logger
from src.utils.encryption import generate_snowflake_id

from .bookmarks import BookmarkService

#: Closed set of client-selectable due presets. ``custom`` is never accepted
#: from a client; it is only the stored value for an explicit ``due_at``.
REMINDER_PRESETS = ("one_hour", "tomorrow", "next_week")
STORED_PRESET_CUSTOM = "custom"

MAX_REMINDERS_PER_USER = 100
MAX_LIST_LIMIT = 100
#: A reminder may be due at most this far in the future (30 days, in ms).
MAX_DUE_AHEAD_MS = 30 * 24 * 60 * 60 * 1000
_ONE_HOUR_MS = 60 * 60 * 1000
_ONE_WEEK_MS = 7 * 24 * _ONE_HOUR_MS


class InvalidDueError(ValueError):
    """The requested due instant is malformed, past, or too far ahead.

    A ``ValueError`` subclass so direct service callers keep the usual
    validation contract, while routes can still tell a bad due time (422)
    apart from the access failures (mapped to an identical 404).
    """


class ReminderLimitError(Exception):
    """The user already holds the maximum number of pending reminders."""


def _now_ms() -> int:
    return int(time.time() * 1000)


def _parse_due_at_iso(value: Any) -> int:
    """Parse an ISO-8601 instant to epoch milliseconds.

    A trailing ``Z`` is accepted, an aware value is converted to UTC, and a
    naive value is read as UTC (the client sends an explicit UTC instant
    computed from its local wall clock, so a naive stamp carries no offset to
    honour). Anything unparseable raises :class:`InvalidDueError`.
    """
    if not isinstance(value, str) or not value.strip():
        raise InvalidDueError("due_at must be an ISO-8601 instant")
    text = value.strip()
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        raise InvalidDueError("due_at must be an ISO-8601 instant") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def resolve_due_at_ms(
    preset: Optional[str] = None,
    due_at: Optional[str] = None,
    now_ms: Optional[int] = None,
) -> int:
    """Resolve a preset and/or explicit ISO instant to epoch milliseconds.

    An explicit ``due_at`` wins when both are supplied (the client sends a
    preset together with the instant it resolved locally, notably tomorrow
    09:00 in the user's own timezone). Presets resolve server-side against
    ``now``: ``one_hour`` and ``next_week`` are fixed offsets, ``tomorrow``
    is 09:00 UTC on the next UTC calendar day when no explicit instant was
    supplied. The result must be strictly in the future and no more than
    30 days ahead.
    """
    if now_ms is None:
        now_ms = _now_ms()
    if preset is not None and preset not in REMINDER_PRESETS:
        raise InvalidDueError("unknown reminder preset")
    if due_at is not None:
        due_ms = _parse_due_at_iso(due_at)
    elif preset == "one_hour":
        due_ms = now_ms + _ONE_HOUR_MS
    elif preset == "next_week":
        due_ms = now_ms + _ONE_WEEK_MS
    elif preset == "tomorrow":
        now_dt = datetime.fromtimestamp(now_ms / 1000, tz=timezone.utc)
        tomorrow = now_dt.date().toordinal() + 1
        due_dt = datetime.fromordinal(tomorrow).replace(
            hour=9, tzinfo=timezone.utc
        )
        due_ms = int(due_dt.timestamp() * 1000)
    else:
        raise InvalidDueError("preset or due_at is required")
    if due_ms <= now_ms:
        raise InvalidDueError("due_at must be in the future")
    if due_ms > now_ms + MAX_DUE_AHEAD_MS:
        raise InvalidDueError("due_at is too far in the future")
    return due_ms


def _iso_from_ms(ms: Any) -> Optional[str]:
    try:
        return (
            datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _row_value(row: Any, key: str, index: int) -> Any:
    if isinstance(row, dict):
        return row.get(key)
    try:
        return row[index]
    except Exception:
        return None


class ReminderService:
    """Service for managing per-user message reminders."""

    MAX_REMINDERS_PER_USER = MAX_REMINDERS_PER_USER
    MAX_LIST_LIMIT = MAX_LIST_LIMIT

    def __init__(self, db, messaging_module=None):
        self._db = db
        self._messaging = messaging_module
        # The bookmark service owns the hardened access/view gates; reminders
        # reuse them verbatim so both features share one oracle contract.
        self._access_svc = BookmarkService(db, messaging_module)

    @staticmethod
    def _serialize(row: Any, now_ms: int) -> Dict[str, Any]:
        due_at = _row_value(row, "due_at", 4)
        try:
            due_at_int = int(due_at) if due_at is not None else None
        except (TypeError, ValueError):
            due_at_int = None
        return {
            "id": _row_value(row, "id", 0),
            "user_id": _row_value(row, "user_id", 1),
            "message_id": _row_value(row, "message_id", 2),
            "conversation_id": _row_value(row, "conversation_id", 3),
            "channel_id": _row_value(row, "channel_id", 5),
            "preset": _row_value(row, "preset", 6),
            "due_at": due_at_int,
            "due_at_iso": _iso_from_ms(due_at_int) if due_at_int else None,
            "due": bool(due_at_int is not None and due_at_int <= now_ms),
            "created_at": _row_value(row, "created_at", 7),
        }

    def _resolve_channel_id(self, conversation_id: int) -> Optional[int]:
        """Client-facing server channel id behind a conversation, if any.

        Membership-agnostic like the bookmark bulk binding read: it only ever
        runs for a message the caller was just proven able to read, and the
        value is only returned to that same owner.
        """
        try:
            row = self._db.fetch_one(
                "SELECT id FROM srv_channels "
                "WHERE conversation_id = ? AND deleted = 0 ORDER BY id LIMIT 1",
                (conversation_id,),
            )
        except Exception:
            return None
        if not row:
            return None
        try:
            return int(row["id"] if isinstance(row, dict) else row[0])
        except (TypeError, ValueError, KeyError, IndexError):
            return None

    def create_reminder(
        self,
        user_id: int,
        message_id: int,
        preset: Optional[str] = None,
        due_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a reminder for a message the user can read.

        The due instant is validated before any message lookup, so a malformed
        or out-of-window ``due_at`` is rejected identically whether or not the
        message exists. Access failures raise ``ValueError``/``PermissionError``
        from the shared bookmark gate; route layers MUST map those to the same
        HTTP 404 "Message not found" (no existence oracle).
        """
        now_ms = _now_ms()
        due_ms = resolve_due_at_ms(preset=preset, due_at=due_at, now_ms=now_ms)
        stored_preset = preset if preset in REMINDER_PRESETS else STORED_PRESET_CUSTOM

        msg_row = self._db.fetch_one(
            "SELECT conversation_id FROM msg_messages WHERE id = ? AND deleted = 0",
            (message_id,),
        )
        if not msg_row:
            raise ValueError("Message not found")
        conversation_id = int(
            msg_row["conversation_id"] if isinstance(msg_row, dict) else msg_row[0]
        )
        # Raises PermissionError for non-participants / no live read grant.
        self._access_svc._ensure_bookmark_access(
            user_id, message_id, conversation_id
        )

        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM user_reminders WHERE user_id = ?",
            (user_id,),
        )
        count = (
            (count_row["count"] if isinstance(count_row, dict) else count_row[0])
            if count_row
            else 0
        )
        if int(count or 0) >= self.MAX_REMINDERS_PER_USER:
            raise ReminderLimitError("Maximum reminders per user reached")

        reminder_id = generate_snowflake_id()
        channel_id = self._resolve_channel_id(conversation_id)
        self._db.execute(
            "INSERT INTO user_reminders "
            "(id, user_id, message_id, conversation_id, due_at, channel_id, "
            "preset, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                reminder_id,
                user_id,
                message_id,
                conversation_id,
                due_ms,
                channel_id,
                stored_preset,
                now_ms,
            ),
        )
        logger.debug(f"User {user_id} set a reminder on message {message_id}")
        row = self._db.fetch_one(
            "SELECT * FROM user_reminders WHERE id = ?", (reminder_id,)
        )
        return self._serialize(row, now_ms) if row else {}

    def list_reminders(
        self, user_id: int, limit: int = 50
    ) -> List[Dict[str, Any]]:
        """List the user's own reminders, soonest due first.

        Rows pointing at messages the caller can no longer view (deleted,
        participation revoked, or the backing channel's ``messages.read``
        grant revoked) are silently dropped, mirroring the bookmark listing
        gate, so listing never leaks inaccessible message metadata.
        """
        try:
            requested = int(limit)
        except (TypeError, ValueError):
            requested = 0
        limit = max(0, min(requested, self.MAX_LIST_LIMIT))
        if limit == 0:
            return []
        rows = self._db.fetch_all(
            "SELECT * FROM user_reminders WHERE user_id = ? "
            "ORDER BY due_at ASC, id ASC LIMIT ?",
            (user_id, limit),
        )
        now_ms = _now_ms()
        results = [self._serialize(row, now_ms) for row in rows or []]

        # Channel display names for the distinct conversations on this page.
        channel_names: Dict[Any, Optional[str]] = {}
        for item in results:
            conv = item.get("conversation_id")
            if conv in channel_names:
                continue
            channel_names[conv] = self._channel_name(item.get("channel_id"), conv)

        messages = None
        if self._messaging is not None:
            bulk = getattr(self._messaging, "get_messages_by_ids", None)
            if callable(bulk):
                try:
                    candidate = bulk(
                        user_id, [item["message_id"] for item in results]
                    )
                    if isinstance(candidate, dict):
                        messages = candidate
                except Exception as enrich_error:
                    logger.debug(
                        f"reminder bulk enrichment failed: {enrich_error}"
                    )
        read_verdicts = (
            self._access_svc._read_verdicts(
                user_id, [item["conversation_id"] for item in results]
            )
            if self._messaging is not None
            else {}
        )

        kept: List[Dict[str, Any]] = []
        for item in results:
            try:
                msg = None
                if messages is not None:
                    msg = messages.get(item["message_id"])
                    if msg is None:
                        try:
                            msg = messages.get(int(item["message_id"]))
                        except (TypeError, ValueError):
                            msg = None
                elif self._messaging is not None:
                    msg = self._messaging.get_message(user_id, item["message_id"])
                if msg is not None:
                    conv_key = self._access_svc._strict_conversation_key(
                        item["conversation_id"]
                    )
                    if conv_key is None or not read_verdicts.get(conv_key, False):
                        continue
                    content = getattr(msg, "content", None)
                    if content is None and isinstance(msg, dict):
                        content = msg.get("content")
                    item["content_preview"] = (content or "")[:200]
                    item["author_id"] = getattr(
                        msg, "author_id", msg.get("author_id") if isinstance(msg, dict) else None
                    )
                    item["message_created_at"] = getattr(
                        msg,
                        "created_at",
                        msg.get("created_at") if isinstance(msg, dict) else None,
                    )
                else:
                    # No messaging module (or it could not resolve the
                    # message): fail closed on the direct probe, and only
                    # preview rows it proves viewable.
                    if not self._access_svc._is_viewable_by(
                        user_id, item["message_id"]
                    ):
                        continue
                    preview = self._direct_preview(item["message_id"])
                    if preview is None:
                        continue
                    item["content_preview"], item["author_id"], item[
                        "message_created_at"
                    ] = preview
            except Exception as enrich_error:
                logger.debug(f"reminder enrichment failed: {enrich_error}")
                continue
            item["channel_name"] = channel_names.get(item["conversation_id"])
            kept.append(item)
        return kept

    def _direct_preview(self, message_id: int):
        try:
            row = self._db.fetch_one(
                "SELECT content, author_id, created_at FROM msg_messages "
                "WHERE id = ? AND deleted = 0",
                (message_id,),
            )
        except Exception:
            return None
        if not row:
            return None
        if isinstance(row, dict):
            return (row.get("content") or "")[:200], row.get("author_id"), row.get(
                "created_at"
            )
        return (row[0] or "")[:200], row[1], row[2]

    def _channel_name(self, channel_id: Any, conversation_id: Any) -> Optional[str]:
        try:
            if channel_id is not None:
                row = self._db.fetch_one(
                    "SELECT name FROM srv_channels WHERE id = ? AND deleted = 0",
                    (channel_id,),
                )
            else:
                row = self._db.fetch_one(
                    "SELECT name FROM srv_channels "
                    "WHERE conversation_id = ? AND deleted = 0 ORDER BY id LIMIT 1",
                    (conversation_id,),
                )
        except Exception:
            return None
        if not row:
            return None
        return row.get("name") if isinstance(row, dict) else row[0]

    def dismiss_reminder(self, user_id: int, reminder_id: int) -> bool:
        """Delete one of the caller's own reminders; False when not theirs."""
        cursor = self._db.execute(
            "DELETE FROM user_reminders WHERE id = ? AND user_id = ?",
            (reminder_id, user_id),
        )
        return int(getattr(cursor, "rowcount", 0) or 0) > 0
