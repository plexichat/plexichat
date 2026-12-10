from typing import Optional, List, Dict, Any, Iterable, cast
from array import array
from bisect import bisect_left, bisect_right
import utils.logger as logger
from src.core.base import SnowflakeID
from ..models import (
    Reaction,
    ReactionCount,
    ReactionUser,
    MessageReactions,
)
from ..exceptions import (
    MessageNotFoundError,
    ReactionNotFoundError,
    ReactionExistsError,
    CustomEmojiNotFoundError,
    ReactionLimitError,
    PermissionDeniedError,
    UserBlockedError,
    InvalidEmojiError,
)


from .bounds import validate_bulk_message_ids
from .cache import reaction_read_key, _MISS
from .protocol import ReactionProtocol


# One statement re-checks both reaction quotas at the instant of the insert.
# The old flow read the message-wide and per-user distinct counts in a plain
# SELECT and only then issued a bare INSERT. Under PostgreSQL READ COMMITTED
# two concurrent adds can both observe below-cap counts and both insert,
# pushing the message (or the user) past the configured quota -- the same
# check-then-insert TOCTOU the custom-emoji quota was hardened against in
# emojis.py. The guard subqueries see table state *before* the new row exists,
# so exactly the callers that still fit get a row and rowcount == 0 is an
# authoritative "limit reached / duplicate" signal. add_reaction() additionally
# takes an advisory xact lock on Postgres to serialize concurrent adds to the
# same message; on SQLite the single statement is serialized by the write lock.
# A subquery table alias keeps these guards distinct from the early grouped
# quota probe's text (which callers/tests rely on for the fast path).
_ATOMIC_REACTION_INSERT_SQL = """
INSERT INTO react_reactions
    (id, message_id, user_id, emoji, is_custom, custom_emoji_id, created_at)
SELECT ?, ?, ?, ?, ?, ?, ?
WHERE NOT EXISTS (
    SELECT 1 FROM react_reactions
    WHERE message_id = ? AND user_id = ? AND emoji = ?
)
AND (
    EXISTS (SELECT 1 FROM react_reactions rr WHERE rr.message_id = ? AND rr.emoji = ?)
    OR (SELECT COUNT(DISTINCT rr.emoji) FROM react_reactions rr WHERE rr.message_id = ?) < ?
)
AND (SELECT COUNT(DISTINCT CASE WHEN rr.user_id = ? THEN rr.emoji END)
     FROM react_reactions rr WHERE rr.message_id = ?) < ?
"""


def _compact_reactor_ids(user_ids: Iterable[int]):
    """Return a sorted, compact reactor-id container for the shared aggregate.

    ``get_reactions_batch`` keeps every reactor of a page in the
    viewer-independent base so the per-viewer block filter and the ``me`` bit
    can be derived without another query.  A Python list of ints costs ~36
    bytes per reactor, and every viewer-body miss used to re-scan it twice
    (once to build the filtered list, once for ``viewer in users``).  Store the
    ids sorted in an ``array('q')`` (8 bytes each) so the overlay can use binary
    search: ``me`` is O(log n), and subtracting a viewer's blocked reactors is
    O(|blocked| log n) instead of O(reactors).
    """
    ordered = sorted(user_ids)
    try:
        return array("q", ordered)
    except (OverflowError, TypeError):
        # Corrupt/legacy ids outside the signed 64-bit range cannot live in an
        # int64 array; keep the exact values in a sorted tuple (bisect works on
        # both containers).
        return tuple(ordered)


def _reactor_count_excluding(reactors, blocked_ids) -> int:
    """Count reactors not in ``blocked_ids`` without a full linear scan.

    ``reactors`` is sorted (see :func:`_compact_reactor_ids`), so each blocked
    id is located with two binary searches.  When the blocked set is larger
    than the reactor set, scan the reactors once instead so the work stays
    bounded by the smaller side.
    """
    total = len(reactors)
    if not blocked_ids or total == 0:
        return total
    if len(blocked_ids) <= total:
        hidden = 0
        for blocked in blocked_ids:
            left = bisect_left(reactors, blocked)
            hidden += bisect_right(reactors, blocked, left) - left
        return total - hidden
    return sum(1 for uid in reactors if uid not in blocked_ids)


def _reactor_present(reactors, user_id) -> bool:
    """Whether ``user_id`` reacted, via binary search on a sorted container."""
    index = bisect_left(reactors, user_id)
    return index < len(reactors) and reactors[index] == user_id


def _parse_reactor_ids(aggregated) -> List[int]:
    """Split a database-concatenated reactor id list into integers.

    The grouped aggregate returns one text value per emoji group
    (``GROUP_CONCAT`` on SQLite, ``STRING_AGG`` on PostgreSQL) rather than one
    row per reactor.  Legacy non-numeric ids are skipped -- exactly what the
    old per-row hydration did -- so a corrupt value can never become a viewer
    identity.
    """
    if aggregated is None:
        return []
    parsed = []
    for token in str(aggregated).split(","):
        try:
            parsed.append(int(token))
        except (TypeError, ValueError):
            continue
    return parsed


def _is_genuine_conversation_owner(owner_id, user_id) -> bool:
    """Only a genuine ``int`` owner id from the authoritative row proves ownership.

    Both reaction-wipe paths used a loose ``conv["owner_id"] != user_id``
    comparison. A malformed-but-coercible value in that column (a float id such
    as ``7.0``, or ``True``) compares equal to a non-owner's integer id, so a
    member-role participant is treated as the group owner and may wipe every
    reaction on a message. Require a genuine integer from the row and fail
    closed otherwise. ``type()`` (not ``isinstance``) also rejects ``bool``, an
    ``int`` subclass.
    """
    if type(owner_id) is not int:
        return False
    return owner_id == int(user_id)


def _server_authoritative_actor(fallback: Any) -> Any:
    """Return the identity the server authenticated for this request.

    ``ReactionOpsMixin`` is also reachable via the module-level
    ``reactions.remove_all_reactions*`` helpers, so its ``user_id`` argument is
    caller-controlled. A forged value would attribute a privileged bulk
    removal to the wrong actor in the permanent, tamper-evident audit trail.
    Prefer the identity the auth middleware bound to this request; retain the
    explicit value only for non-request callers (workers, internal calls and
    test doubles). This mirrors the pin/unpin and artifact-read sinks.
    """
    try:
        from src.core.admin.logging import (
            _server_authoritative_actor as _resolve_actor,
        )

        return _resolve_actor(fallback)
    except Exception:  # pragma: no cover - core import-cycle guard
        pass
    try:
        from src.api.middleware.request_context import current_context

        ctx = current_context()
        if ctx is None:
            return fallback
        user = getattr(ctx, "user", None)
        if user is None:
            return fallback
        user_id = getattr(user, "user_id", None)
        if user_id is None or isinstance(user_id, bool):
            return fallback
        actor = int(user_id)
    except Exception:  # pragma: no cover - unwired dependency
        return fallback
    return actor if actor > 0 else fallback


def _audit_reaction_removal(
    action: str,
    actor_id: Any,
    message_id: Any,
    details: Dict[str, Any],
) -> None:
    """Append tamper-evident evidence of a completed bulk reaction removal.

    A privileged clear-all on another user's message, or a moderator emoji
    wipe, destroys reaction rows across users. The ``logger.debug`` line is
    transient and can be edited or removed by anyone able to write the process
    logs, so on its own it is not evidence. Record the completed operation in
    the shared append-only, HMAC-chained audit store instead, the same helper
    the artifact-retention purge uses. ``actor_id`` is the server-authenticated
    caller identity supplied by the route (never a client-controlled field);
    ``details`` carries only server-computed facts. A failed append is reported
    as a bounded, secret-safe warning but never turns a completed removal into
    a failed one.
    """
    try:
        from src.core.telemetry.audit import AuditChain

        AuditChain().append(
            action=action,
            actor_id=actor_id if actor_id is not None else "system",
            target_type="message",
            target_id=message_id,
            details=details,
        )
    except Exception as exc:
        from src.core.security.audit import safe_log_line

        logger.warning(safe_log_line("reactions.bulk_removal.audit_failed", exc))


class ReactionOpsMixin(ReactionProtocol):
    def add_reaction(
        self, user_id: SnowflakeID, message_id: SnowflakeID, emoji: str
    ) -> Reaction:
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        channel = self._get_channel_for_conversation(msg["conversation_id"])
        if channel:
            if not self._check_server_permission(
                user_id, channel["server_id"], channel["id"]
            ):
                raise PermissionDeniedError(
                    "Missing permission to add reactions", "messages.add_reactions"
                )

        if self._relationships and self._is_blocked_by_either(
            user_id, msg["author_id"]
        ):
            raise UserBlockedError("Cannot react to this message")

        is_custom, custom_emoji_id, normalized_emoji = self._validate_emoji(emoji)

        if is_custom:
            if custom_emoji_id is None:
                raise CustomEmojiNotFoundError("Custom emoji not found")
            # Resolve the owning server from the database, never from the
            # attacker-controlled token. Channel messages already scope the
            # emoji to the channel's server below, but a DM has no channel and
            # previously skipped every server check: any caller who knew an
            # emoji id could use an emoji owned by a server they are not in
            # (including private servers). Gate on real membership of the
            # owning server in every context and fail closed when it cannot
            # be verified.
            owner_row = self._db.fetch_one(
                "SELECT server_id FROM react_custom_emoji "
                "WHERE id = ? AND available = 1",
                (custom_emoji_id,),
            )
            if not owner_row:
                raise CustomEmojiNotFoundError("Custom emoji not found")
            owner_server_id = owner_row["server_id"]
            if owner_server_id:
                servers_mod = self._servers
                if not servers_mod:
                    logger.warning(
                        "Servers module unavailable; denying custom emoji %s "
                        "whose owning server cannot be verified",
                        custom_emoji_id,
                    )
                    raise CustomEmojiNotFoundError("Custom emoji not found")
                try:
                    member = servers_mod.get_member(owner_server_id, user_id)
                except Exception as exc:
                    logger.error(
                        "Failed to verify membership for custom emoji %s in "
                        "server %s: %s",
                        custom_emoji_id,
                        owner_server_id,
                        exc,
                    )
                    raise CustomEmojiNotFoundError("Custom emoji not found") from exc
                if not member:
                    raise CustomEmojiNotFoundError("Custom emoji not found")
            if channel:
                if not self._validate_custom_emoji_for_server(
                    custom_emoji_id, channel["server_id"]
                ):
                    raise CustomEmojiNotFoundError(
                        "Custom emoji not found in this server"
                    )

        # The duplicate-reaction check used to run here *and* again inside the
        # transaction below.  The in-transaction probe is the authoritative one
        # (it is race-safe, and the UNIQUE(message_id, user_id, emoji) constraint
        # is the final backstop), so this pre-transaction copy was a redundant
        # extra query on every single add.  Dropping it saves one round trip on
        # the hot path without changing the error mapping.

        max_reactions = self._config.get("max_reactions_per_message", 20)
        if channel:
            srv_row = self._db.fetch_one(
                "SELECT max_reactions_per_message FROM srv_servers WHERE id = ?",
                (channel["server_id"],),
            )
            if srv_row and srv_row["max_reactions_per_message"]:
                max_reactions = srv_row["max_reactions_per_message"]

        max_user_reactions = self._config.get("max_unique_reactions_per_user", 50)

        try:
            self._db.begin_transaction()

            if getattr(self._db, "type", "") == "postgres":
                # PostgreSQL READ COMMITTED would let two concurrent adds both
                # pass the quota probe below. Serialize per message with an
                # advisory xact lock; namespace 103 stays clear of the sticker
                # (102), emoji (100/101) and invite (1/2) lock namespaces, and
                # masking to 30 bits keeps the key in signed int4 range.
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (103, int(message_id) & 0x3FFFFFFF),
                )

            existing = self._db.fetch_one(
                "SELECT 1 FROM react_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?",
                (message_id, user_id, normalized_emoji),
            )
            if existing:
                self._db.rollback()
                raise ReactionExistsError("You have already reacted with this emoji")

            # All three quota gates below read the same ``message_id`` slice of
            # react_reactions. Fold them into one conditional-aggregate pass
            # instead of scanning the rows three separate times (message-wide
            # distinct count, "is this emoji already on the message", and this
            # user's distinct count).
            quota = self._db.fetch_one(
                """SELECT COUNT(DISTINCT emoji) AS unique_count,
                          MAX(CASE WHEN emoji = ? THEN 1 ELSE 0 END) AS emoji_on_message,
                          COUNT(DISTINCT CASE WHEN user_id = ? THEN emoji END) AS user_unique_count
                   FROM react_reactions WHERE message_id = ?""",
                (normalized_emoji, user_id, message_id),
            )
            unique_count = quota["unique_count"] if quota else 0
            # NOTE: this is a MESSAGE-wide flag, not a per-user one -- it
            # answers "is this emoji already present on the message at all?".
            # It is the right gate for the message-level cap below (only a
            # genuinely new distinct emoji consumes a message slot), but it
            # must never gate the per-user cap.
            emoji_on_message = bool(quota["emoji_on_message"]) if quota else False
            user_unique_count = quota["user_unique_count"] if quota else 0

            if not emoji_on_message and unique_count >= max_reactions:
                self._db.rollback()
                raise ReactionLimitError(
                    f"Message has reached maximum of {max_reactions} unique reactions",
                    max_reactions,
                    unique_count,
                )

            # The per-user cap counts THIS user's distinct emoji, so it must be
            # evaluated unconditionally. It previously reused the
            # message-wide ``emoji_on_message`` flag as a short-circuit, which
            # silently disabled the cap for every emoji some other user had
            # already reacted with -- a user at their limit could keep adding
            # distinct emoji as long as each one already existed on the
            # message. The duplicate check above has already rejected the only
            # case where this insert would not grow the user's distinct count.
            if user_unique_count >= max_user_reactions:
                self._db.rollback()
                raise ReactionLimitError(
                    f"User has reached maximum of {max_user_reactions} unique reactions per message",
                    max_user_reactions,
                    user_unique_count,
                )

            now = self._get_timestamp()
            reaction_id = self._generate_id()

            # Authoritative, race-safe insert: the quota guards above are only
            # advisory feedback (a concurrent add can commit between them and
            # this statement). This single statement re-checks the duplicate and
            # both quotas against live table state at insert time. rowcount == 0
            # means the guard refused the row — a racer either created this
            # exact reaction first or consumed the last quota slot — so fail
            # closed and map the refusal to the usual error.
            cursor = self._db.execute(
                _ATOMIC_REACTION_INSERT_SQL,
                (
                    reaction_id,
                    message_id,
                    user_id,
                    normalized_emoji,
                    1 if is_custom else 0,
                    custom_emoji_id,
                    now,
                    message_id,
                    user_id,
                    normalized_emoji,
                    message_id,
                    normalized_emoji,
                    message_id,
                    max_reactions,
                    user_id,
                    message_id,
                    max_user_reactions,
                ),
            )

            if getattr(cursor, "rowcount", 0) == 0:
                duplicate = self._db.fetch_one(
                    "SELECT id FROM react_reactions "
                    "WHERE message_id = ? AND user_id = ? AND emoji = ? LIMIT 1",
                    (message_id, user_id, normalized_emoji),
                )
                if duplicate:
                    raise ReactionExistsError(
                        "You have already reacted with this emoji"
                    )
                raise ReactionLimitError(
                    "Reaction quota reached while adding reaction",
                    max_reactions,
                    0,
                )

            self._db.commit()
            # A committed write invalidates every viewer's cached aggregation:
            # counts and the per-viewer ``me`` flag for this message changed.
            self._invalidate_reaction_reads()

        except ReactionLimitError:
            self._db.rollback()
            raise
        except ReactionExistsError:
            self._db.rollback()
            raise
        except Exception as e:
            self._db.rollback()
            if self._is_unique_violation(e):
                raise ReactionExistsError("You have already reacted with this emoji")
            raise

        logger.debug(
            f"Reaction {reaction_id} added to message {message_id} by user {user_id}"
        )

        # Build the result from the values just written instead of re-reading
        # the row with ``get_reaction``.  Every field below is exactly what the
        # INSERT above persisted (``is_custom`` is stored as 0/1 and restored
        # to bool), so callers receive an identical ``Reaction`` without the
        # extra SELECT on this hot path.
        return Reaction(
            id=reaction_id,
            message_id=message_id,
            user_id=user_id,
            emoji=normalized_emoji,
            is_custom=bool(is_custom),
            custom_emoji_id=custom_emoji_id,
            created_at=now,
        )

    def remove_reaction(
        self, user_id: SnowflakeID, message_id: SnowflakeID, emoji: str
    ) -> bool:
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        if self._relationships and self._is_blocked_by_either(
            user_id, msg["author_id"]
        ):
            raise UserBlockedError("Cannot react to this message")

        is_custom, custom_emoji_id, normalized_emoji = self._validate_emoji(emoji)

        any_reaction = self._db.fetch_one(
            "SELECT 1 FROM react_reactions WHERE message_id = ? AND emoji = ?",
            (message_id, normalized_emoji),
        )
        if not any_reaction:
            raise ReactionNotFoundError("Reaction not found")

        existing = self._db.fetch_one(
            "SELECT id FROM react_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?",
            (message_id, user_id, normalized_emoji),
        )
        if not existing:
            raise PermissionDeniedError("Cannot remove reaction added by someone else")

        cursor = self._db.execute(
            "DELETE FROM react_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?",
            (message_id, user_id, normalized_emoji),
        )

        if getattr(cursor, "rowcount", 1) == 0:
            raise ReactionNotFoundError("Reaction not found")

        logger.debug(f"Reaction removed from message {message_id} by user {user_id}")

        self._invalidate_reaction_reads()
        return True

    def remove_all_reactions(
        self, user_id: SnowflakeID, message_id: SnowflakeID
    ) -> int:
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        channel = self._get_channel_for_conversation(msg["conversation_id"])
        if channel:
            if not self._check_server_permission(
                user_id,
                channel["server_id"],
                channel["id"],
                permission="messages.manage",
            ):
                raise PermissionDeniedError(
                    "Missing permission to manage messages", "messages.manage"
                )
        else:
            # Fail closed: a soft-deleted (or missing) conversation must deny
            # the wipe instead of skipping the permission block entirely.
            conv = self._get_conversation(msg["conversation_id"])
            if not conv:
                raise PermissionDeniedError(
                    "Cannot verify permissions to remove all reactions"
                )
            if not _is_genuine_conversation_owner(conv["owner_id"], user_id):
                participant = self._db.fetch_one(
                    "SELECT role FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
                    (msg["conversation_id"], user_id),
                )
                if not participant or participant["role"] not in ("owner", "admin"):
                    raise PermissionDeniedError(
                        "Only conversation owner or admin can remove all reactions"
                    )

        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM react_reactions WHERE message_id = ?",
            (message_id,),
        )
        count = count_row["count"] if count_row else 0

        self._db.execute(
            "DELETE FROM react_reactions WHERE message_id = ?", (message_id,)
        )

        # Tamper-evident record of the privileged clear-all. The actor is
        # the identity the server authenticated for this request, not a value
        # supplied by the caller.
        _audit_reaction_removal(
            "reactions.clear_all",
            _server_authoritative_actor(user_id),
            message_id,
            {
                "removed": count,
                "channel_id": channel["id"] if channel else None,
                "server_id": channel["server_id"] if channel else None,
            },
        )

        logger.debug(
            f"All reactions ({count}) removed from message {message_id} by user {user_id}"
        )

        self._invalidate_reaction_reads()
        return count

    def remove_all_reactions_for_emoji(
        self, user_id: int, message_id: int, emoji: str
    ) -> int:
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        channel = self._get_channel_for_conversation(msg["conversation_id"])
        if channel:
            if not self._check_server_permission(
                user_id,
                channel["server_id"],
                channel["id"],
                permission="messages.manage",
            ):
                raise PermissionDeniedError(
                    "Missing permission to manage messages", "messages.manage"
                )
        else:
            # Fail closed: a soft-deleted (or missing) conversation must deny
            # the wipe instead of skipping the permission block entirely.
            conv = self._get_conversation(msg["conversation_id"])
            if not conv:
                raise PermissionDeniedError(
                    "Cannot verify permissions to remove reactions"
                )
            if not _is_genuine_conversation_owner(conv["owner_id"], user_id):
                participant = self._db.fetch_one(
                    "SELECT role FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
                    (msg["conversation_id"], user_id),
                )
                if not participant or participant["role"] not in ("owner", "admin"):
                    raise PermissionDeniedError(
                        "Only conversation owner or admin can remove reactions"
                    )

        is_custom, custom_emoji_id, normalized_emoji = self._validate_emoji(emoji)

        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM react_reactions WHERE message_id = ? AND emoji = ?",
            (message_id, normalized_emoji),
        )
        count = count_row["count"] if count_row else 0

        self._db.execute(
            "DELETE FROM react_reactions WHERE message_id = ? AND emoji = ?",
            (message_id, normalized_emoji),
        )

        # Tamper-evident record of the privileged emoji wipe, with the
        # server-authoritative actor and only validated/server-derived facts.
        _audit_reaction_removal(
            "reactions.remove_all_for_emoji",
            _server_authoritative_actor(user_id),
            message_id,
            {
                "removed": count,
                "emoji": normalized_emoji,
                "channel_id": channel["id"] if channel else None,
                "server_id": channel["server_id"] if channel else None,
            },
        )

        logger.debug(
            f"All reactions for emoji {emoji} ({count}) removed from message {message_id}"
        )

        self._invalidate_reaction_reads()
        return count

    def get_reaction(self, reaction_id: SnowflakeID) -> Optional[Reaction]:
        row = self._db.fetch_one(
            "SELECT * FROM react_reactions WHERE id = ?", (reaction_id,)
        )

        if not row:
            return None

        return self._row_to_reaction(row)

    def get_reactions(
        self, user_id: SnowflakeID, message_id: SnowflakeID
    ) -> MessageReactions:
        # NOTE: this single-message aggregate is deliberately NOT memoized here.
        # The HTTP layer already caches its serialized body with a per-credential
        # key (``authenticated_cache_key``), and callers/tests rely on each call
        # re-running the block-filter query (e.g. the deterministic-params
        # regression).  The L0 cache below targets the *other* hot read paths
        # (batch hydration, counts, reactor lists) that have no response cache.
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        query = """SELECT r.emoji, r.is_custom, r.custom_emoji_id, e.url, COUNT(*) as count,
                          MAX(CASE WHEN r.user_id = ? THEN 1 ELSE 0 END) as me
                   FROM react_reactions r
                   LEFT JOIN react_custom_emoji e ON r.custom_emoji_id = e.id
                   WHERE r.message_id = ?"""

        params = [user_id, message_id]

        clause, blocked_params = self._blocked_users_clause("r.user_id", user_id)
        query += clause
        params.extend(blocked_params)

        query += """ GROUP BY r.emoji, r.is_custom, r.custom_emoji_id, e.url
                     ORDER BY MIN(r.created_at)"""

        rows = self._db.fetch_all(query, tuple(params))

        reactions = []
        total = 0

        for row in rows:
            count = row["count"]
            if count > 0:
                reactions.append(
                    ReactionCount(
                        message_id=message_id,
                        emoji=row["emoji"],
                        count=count,
                        is_custom=bool(row["is_custom"]),
                        custom_emoji_id=row["custom_emoji_id"],
                        me=bool(row["me"]),
                        url=row.get("url"),
                    )
                )
                total += count

        return MessageReactions(
            message_id=message_id, reactions=reactions, total_count=total
        )

    def get_reaction_users(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        emoji: str,
        limit: int = 100,
        after_user_id: Optional[SnowflakeID] = None,
        credential: Optional[str] = None,
    ) -> List[ReactionUser]:
        # LIVE GATE: the message + participant checks stay OUTSIDE the cache so
        # a viewer who loses access cannot read a warm reactor list.
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        # Legacy/stored emoji rows may no longer pass the (now stricter)
        # validator; treat them as "no users" instead of erroring reads.
        try:
            is_custom, custom_emoji_id, normalized_emoji = self._validate_emoji(emoji)
        except InvalidEmojiError:
            return []

        max_per_page = self._config.get("max_users_per_reaction_page", 100)
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump every reactor.
        limit = max(0, min(limit, max_per_page))

        def _load_reaction_users() -> List[ReactionUser]:
            query = """SELECT user_id, created_at FROM react_reactions
                       WHERE message_id = ? AND emoji = ?"""
            params = [message_id, normalized_emoji]

            clause, blocked_params = self._blocked_users_clause("user_id", user_id)
            query += clause
            params.extend(blocked_params)

            if after_user_id:
                query += " AND user_id > ?"
                params.append(after_user_id)

            query += " ORDER BY user_id LIMIT ?"
            params.append(limit)

            rows = self._db.fetch_all(query, tuple(params))

            return [
                ReactionUser(user_id=row["user_id"], reacted_at=row["created_at"])
                for row in rows
            ]

        key = reaction_read_key(
            "reaction_users",
            user_id,
            message_id,
            normalized_emoji,
            limit,
            after_user_id or 0,
            credential=credential,
        )
        return self._cached_reaction_read(key, _load_reaction_users)

    def get_user_reactions(
        self,
        user_id: SnowflakeID,
        message_id: SnowflakeID,
        credential: Optional[str] = None,
    ) -> List[Reaction]:
        # LIVE GATE before the cache lookup (see get_reaction_users).
        msg = self._get_message(message_id)
        if not msg:
            raise MessageNotFoundError("Message not found")

        if not self._is_participant(msg["conversation_id"], user_id):
            raise MessageNotFoundError("Message not found")

        def _load_user_reactions() -> List[Reaction]:
            rows = self._db.fetch_all(
                "SELECT * FROM react_reactions WHERE message_id = ? AND user_id = ? ORDER BY created_at",
                (message_id, user_id),
            )
            return [self._row_to_reaction(row) for row in rows]

        key = reaction_read_key(
            "user_reactions", user_id, message_id, credential=credential
        )
        return self._cached_reaction_read(key, _load_user_reactions)

    def _accessible_reaction_message_ids(self, user_id: int, message_ids: List[int]):
        """Live authorization gate for a batch reaction read.

        One bounded query resolves which of the requested messages this viewer
        may still read (the same participant/server-member rule the aggregation
        query uses).  It runs on *every* batch call, including cache hits, so a
        revoked membership hides its messages even while a warm aggregation
        body still exists.  Only the expensive aggregation is cached.

        Deleting a server channel tombstones its linked ``msg_conversations``
        row (``deleted = 1``) and its ``srv_channels`` row, but deliberately
        leaves the per-member ``msg_participants`` rows and the reaction rows
        intact.  The raw participant/member predicates below would therefore
        keep authorizing a deleted channel's conversation-id alias.  Fail
        closed by excluding explicitly tombstoned conversations before either
        grant is considered, and by requiring the channel branch to reference
        a live (non-deleted) channel.  A conversation whose liveness cannot be
        established as tombstoned keeps its historical behaviour, mirroring the
        other read-surface gates.
        """
        placeholders = ",".join("?" * len(message_ids))
        query = f"""SELECT m.id FROM msg_messages m
                    WHERE m.id IN ({placeholders})
                      AND NOT EXISTS (
                        SELECT 1 FROM msg_conversations mc
                        WHERE mc.id = m.conversation_id AND mc.deleted = 1
                      )
                      AND (
                        m.conversation_id IN (
                            SELECT p.conversation_id FROM msg_participants p
                            WHERE p.user_id = ?
                        )
                        OR m.conversation_id IN (
                            SELECT sc.conversation_id FROM srv_channels sc
                            JOIN srv_members sm ON sc.server_id = sm.server_id
                            WHERE sm.user_id = ? AND sc.deleted = 0
                        )
                      )"""
        rows = self._db.fetch_all(query, (*message_ids, user_id, user_id))
        return {row["id"] for row in rows}

    def _load_reaction_aggregate_base(
        self, message_ids: List[int]
    ) -> Dict[int, Dict[tuple, Dict[str, Any]]]:
        """Load the viewer-independent reaction aggregate for a message page.

        One query returns every reactor row for the requested messages.  The
        per-emoji ``count``, the per-viewer ``me`` flag and the two-way block
        filter are all derived from these rows in :meth:`get_reactions_batch`,
        so this result can be shared by every viewer of the same page.  The
        access gate is deliberately NOT part of this query: it is viewer
        specific and runs live on every call before any body is served.

        Ordering mirrors the old ``GROUP BY ... ORDER BY MIN(created_at)`` so
        the first row seen for an emoji is its first reaction, which keeps the
        pill order (and therefore the serialized response) identical.

        Each emoji's reactor ids are stored as a sorted, compact int64 array
        (see :func:`_compact_reactor_ids`) rather than a list of Python ints:
        this is a 4-5x smaller footprint per reactor and lets every viewer's
        block/``me`` overlay binary-search instead of scanning every reactor.

        The database groups the rows (one row per message/emoji group) and
        concatenates each group's reactor ids, instead of shipping one row per
        reactor through the driver: a page of 100 messages easily carries tens
        of thousands of reaction rows but at most a few dozen groups per
        message, and the per-row dict hydration dominated the load.
        """
        placeholders = ",".join("?" * len(message_ids))
        reactor_ids = (
            "STRING_AGG(CAST(r.user_id AS TEXT), ',')"
            if getattr(self._db, "type", "") == "postgres"
            else "GROUP_CONCAT(r.user_id)"
        )
        query = f"""/* reaction_aggregate_base */
                    SELECT r.message_id, r.emoji, r.is_custom, r.custom_emoji_id, e.url,
                           {reactor_ids} AS reactor_ids
                    FROM react_reactions r
                    LEFT JOIN react_custom_emoji e ON r.custom_emoji_id = e.id
                    WHERE r.message_id IN ({placeholders})
                    GROUP BY r.message_id, r.emoji, r.is_custom, r.custom_emoji_id, e.url
                    ORDER BY r.message_id, MIN(r.created_at), MIN(r.id)"""

        base: Dict[int, Dict[tuple, Dict[str, Any]]] = {mid: {} for mid in message_ids}
        for row in self._db.fetch_all(query, tuple(message_ids)):
            msg_id = row["message_id"]
            if msg_id not in base:
                continue
            # Same grouping key the old SQL GROUP BY used.
            key = (
                row["emoji"],
                row["is_custom"],
                row["custom_emoji_id"],
                row.get("url"),
            )
            base[msg_id][key] = {
                "emoji": row["emoji"],
                "is_custom": bool(row["is_custom"]),
                "custom_emoji_id": row["custom_emoji_id"],
                "url": row.get("url"),
                "user_ids": _compact_reactor_ids(
                    _parse_reactor_ids(row["reactor_ids"])
                ),
            }
        return base

    def get_reactions_batch(
        self,
        user_id: int,
        message_ids: List[int],
        credential: Optional[str] = None,
    ) -> Dict[int, List[Dict[str, Any]]]:
        if not message_ids:
            return {}
        message_ids = validate_bulk_message_ids(message_ids)

        # Strict-int viewer id. A malformed id (bool, string, float) is denied
        # outright instead of being laundered into a real principal; 0/None
        # keeps the historical "no viewer" broadcast context.
        if user_id is None:
            viewer = 0
        elif type(user_id) is int:
            viewer = user_id
        else:
            return {mid: [] for mid in message_ids}

        logger.debug(f"Batch fetching reactions for {len(message_ids)} messages")

        # LIVE GATE on every call. The shared base has no access predicate, so
        # authorization cannot be inferred from a warm aggregate: a revoked
        # membership must hide its messages even while the base is cached.
        allowed_ids = self._accessible_reaction_message_ids(viewer, message_ids)

        # Viewer-independent tier: the reactor rows for this page are loaded
        # once and reused by every viewer. It carries no ``me`` bit and no
        # block filter, so it is safe to share across viewers and credentials.
        base_key = reaction_read_key("reactions_batch_base", 0, *message_ids)
        base = self._reaction_read_cache.get(base_key)
        if base is _MISS:
            base = self._load_reaction_aggregate_base(message_ids)
            self._reaction_read_cache.set(base_key, base)

        key = reaction_read_key(
            "reactions_batch", user_id, *message_ids, credential=credential
        )
        cached = self._reaction_read_cache.get(key)
        if cached is _MISS:
            # Two-way block set for this viewer (users they blocked UNION users
            # who blocked them) -- the same predicate the old SQL filter used.
            # ``get_all_blocked_ids`` is the cached canonical two-way lookup;
            # only compute it on a viewer-body miss so warm reads stay cheap.
            blocked_ids = set()
            blocked_ok = True
            if viewer and self._relationships:
                getter = getattr(self._relationships, "get_all_blocked_ids", None)
                try:
                    if callable(getter):
                        values = cast(Iterable[Any], getter(viewer) or [])
                    else:
                        values = cast(Iterable[Any], self._get_blocked_user_ids(viewer))
                    for value in values:
                        try:
                            blocked_ids.add(int(value))
                        except (TypeError, ValueError):
                            continue
                except Exception:
                    # Fail closed: an unresolvable two-way block set means no
                    # reactor can be proven safe to expose to this viewer.
                    blocked_ok = False

            # Layer the viewer-specific bits over the shared aggregate.
            cached = {}
            for mid, entries in base.items():
                pills = []
                for entry in entries.values():
                    # Binary-search the sorted reactor ids instead of building
                    # (and then re-scanning) a filtered list per viewer.
                    count = (
                        _reactor_count_excluding(entry["user_ids"], blocked_ids)
                        if blocked_ok
                        else 0
                    )
                    if count <= 0:
                        continue
                    pills.append(
                        {
                            "emoji": entry["emoji"],
                            "count": count,
                            "me": (
                                blocked_ok
                                and viewer not in blocked_ids
                                and _reactor_present(entry["user_ids"], viewer)
                            ),
                            "is_custom": entry["is_custom"],
                            "custom_emoji_id": entry["custom_emoji_id"],
                            "url": entry["url"],
                        }
                    )
                cached[mid] = pills
            self._reaction_read_cache.set(key, cached)

        result: Dict[int, List[Dict[str, Any]]] = {}
        for mid in message_ids:
            visible = mid in allowed_ids
            result[mid] = list(cached.get(mid, [])) if visible else []
        return result

    def get_reaction_count(
        self,
        message_id: SnowflakeID,
        viewer_id: Optional[SnowflakeID] = None,
        credential: Optional[str] = None,
    ) -> int:
        def _load_count() -> int:
            query = "SELECT COUNT(*) as count FROM react_reactions WHERE message_id = ?"
            params: List[Any] = [message_id]

            # Keep internal counters consistent with the filtered list APIs.
            clause, blocked_params = self._blocked_users_clause("user_id", viewer_id)
            query += clause
            params.extend(blocked_params)

            row = self._db.fetch_one(query, tuple(params))
            return row["count"] if row else 0

        # ``viewer_id`` is part of the key: the block filter is viewer-specific.
        key = reaction_read_key(
            "reaction_count", viewer_id, message_id, credential=credential
        )
        return self._cached_reaction_read(key, _load_count)

    def get_reaction_count_by_emoji(
        self,
        message_id: SnowflakeID,
        emoji: str,
        viewer_id: Optional[SnowflakeID] = None,
        credential: Optional[str] = None,
    ) -> int:
        # Legacy/stored junk rows may no longer pass the stricter validator;
        # report an empty count instead of erroring reads.
        try:
            is_custom, custom_id, normalized = self._validate_emoji(emoji)
        except InvalidEmojiError:
            return 0

        def _load_count_by_emoji() -> int:
            if is_custom:
                query = "SELECT COUNT(*) as count FROM react_reactions WHERE message_id = ? AND custom_emoji_id = ?"
                params: List[Any] = [message_id, custom_id]
            else:
                query = "SELECT COUNT(*) as count FROM react_reactions WHERE message_id = ? AND emoji = ? AND is_custom = 0"
                params = [message_id, normalized]

            clause, blocked_params = self._blocked_users_clause("user_id", viewer_id)
            query += clause
            params.extend(blocked_params)

            row = self._db.fetch_one(query, tuple(params))
            return row["count"] if row else 0

        key = reaction_read_key(
            "reaction_count_emoji",
            viewer_id,
            message_id,
            normalized,
            credential=credential,
        )
        return self._cached_reaction_read(key, _load_count_by_emoji)

    def user_reacted_to_messages(
        self, user_id: int, message_ids: List[int]
    ) -> List[int]:
        if not message_ids:
            return []
        message_ids = validate_bulk_message_ids(message_ids)

        placeholders = ",".join("?" * len(message_ids))
        rows = self._db.fetch_all(
            f"SELECT DISTINCT message_id FROM react_reactions WHERE user_id = ? AND message_id IN ({placeholders})",
            (user_id, *message_ids),
        )
        return [row["message_id"] for row in rows]

    def get_users_who_reacted(
        self,
        user_id: int,
        message_id: SnowflakeID,
        emoji: str,
        credential: Optional[str] = None,
    ) -> List[SnowflakeID]:
        users = self.get_reaction_users(
            user_id=user_id,
            message_id=message_id,
            emoji=emoji,
            credential=credential,
        )
        return [u.user_id for u in users]

    def get_reactions_bulk(
        self,
        user_id: int,
        message_ids: List[int],
        credential: Optional[str] = None,
    ) -> Dict[int, List[Dict[str, Any]]]:
        return self.get_reactions_batch(
            user_id=user_id, message_ids=message_ids, credential=credential
        )
