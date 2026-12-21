"""Typing indicator operations mixin.

Handles starting, stopping, querying, and clearing typing indicators
with Valkey SETs for high-speed lookups and database persistence as fallback.
"""

from typing import List, Tuple

import utils.logger as logger
from src.core.database import (
    valkey_available,
    get_valkey_client,
)

from .base import PresenceManagerBase
from ..models import TypingIndicator
from ..typing_coalesce import TypingWriteCoalescer

# A typing burst re-sends TYPING_START for the same (user, channel) many times
# within a second (clients repeat while typing, and REST + WS can both fire).
# Each frame used to issue two DB writes (a global expiry DELETE and a row
# UPSERT). Coalesce those into one write per short window. The tracker is
# bounded and only consulted when Valkey confirms the live state — see
# ``start_typing`` for the correctness argument.
#: Upper bound on how many members of the cross-worker
#: ``typing:channel:<id>`` set one read may inspect and prune. A worker
#: that dies without running ``stop_typing`` leaves its members behind
#: while peers keep refreshing the shared key TTL; bounding inspection
#: keeps orphan cleanup O(bounded) per read.
MAX_TYPING_ORPHANS_PER_CHECK = 64

_typing_write_coalescer = TypingWriteCoalescer()

# The Valkey typing set grows with every live typist in a channel, so binding
# one placeholder per id crossed the backend parameter ceiling on busy
# channels and failed the whole read. Bind at most 500 ids per statement,
# well under both SQLite and Postgres limits; the union of the chunk results
# is identical to the original single statement.
_TYPING_ID_CHUNK_SIZE = 500


class TypingMixin(PresenceManagerBase):
    """Mixin providing typing indicator operations."""

    def _cleanup_expired_typing(self) -> None:
        """Remove expired typing indicators."""
        now = self._get_timestamp()
        self._db.execute("DELETE FROM pres_typing WHERE expires_at < ?", (now,))

    def start_typing(self, user_id: int, channel_id: int) -> TypingIndicator:
        """
        Start typing indicator in a channel.

        Args:
            user_id: ID of the user
            channel_id: ID of the channel

        Returns:
            TypingIndicator with started_at and expires_at
        """
        self._validate_user(user_id)

        now = self._get_timestamp()
        expires_at = now + self._typing_timeout_ms
        coalesce_key: Tuple[int, int] = (int(user_id), int(channel_id))

        # Refresh the live typing state in Valkey on EVERY frame, coalesced or
        # not. It is cheap and keeps ``get_typing_users`` correct for the whole
        # burst; only the DB writes below are eligible for coalescing.
        valkey_ok = False
        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    key = f"typing:channel:{channel_id}"
                    client.sadd(key, str(user_id))
                    client.expire(key, self._typing_timeout_ms // 1000)

                    client.sadd(f"typing:user:{user_id}", str(channel_id))
                    client.expire(f"typing:user:{user_id}", 60)
                    valkey_ok = True
                except Exception as e:
                    logger.debug(f"Valkey start_typing failed: {e}")

        # CORRECTNESS: skip the redundant DB writes only when the authoritative
        # live state is confirmed in Valkey. Without Valkey the DB row is the
        # sole source of truth (and the expiry fallback), so every frame must
        # still write it and refresh its expires_at.
        claim = _typing_write_coalescer.claim(coalesce_key, coalesce=valkey_ok)
        if claim.write:
            self._cleanup_expired_typing()
            indicator_id = self._generate_id()
            self._db.upsert(
                "pres_typing",
                ["id", "user_id", "channel_id", "started_at", "expires_at"],
                (indicator_id, user_id, channel_id, now, expires_at),
                ["user_id", "channel_id"],
                ["id", "started_at", "expires_at"],
            )
            _typing_write_coalescer.record(coalesce_key, now, expires_at)
            started_at, persisted_expires = now, expires_at
        else:
            # Return the timestamps actually persisted by the last real write
            # instead of fabricating an expiry that was never stored.
            started_at = claim.started_at or now
            persisted_expires = claim.expires_at or expires_at

        logger.debug(f"User {user_id} started typing in channel {channel_id}")

        return TypingIndicator(
            user_id=user_id,
            channel_id=channel_id,
            started_at=started_at,
            expires_at=persisted_expires,
        )

    def stop_typing(self, user_id: int, channel_id: int) -> bool:
        """
        Stop typing indicator in a channel.

        Args:
            user_id: ID of the user
            channel_id: ID of the channel

        Returns:
            True only when the shared Valkey record was torn down;
            False on a broker failure, with local state kept for retry.
        """
        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    client.srem(f"typing:channel:{channel_id}", str(user_id))
                    client.srem(f"typing:user:{user_id}", str(channel_id))
                except Exception as e:
                    logger.debug(f"Valkey stop_typing failed: {e}")
                    # The shared typing member is still live on sibling
                    # workers. Gate EVERY local teardown on the authoritative
                    # SREM: on a broker failure keep the backing row and the
                    # local write claim so a later stop can retry, and report
                    # no release (fail closed).
                    return False

        self._db.execute(
            "DELETE FROM pres_typing WHERE user_id = ? AND channel_id = ?",
            (user_id, channel_id),
        )

        # A stop must drop any live write claim so a start→stop→start burst
        # cannot skip re-inserting the DB row that stop just removed.
        _typing_write_coalescer.invalidate(key=(int(user_id), int(channel_id)))

        logger.debug(f"User {user_id} stopped typing in channel {channel_id}")

        return True

    def _prune_expired_typing_members(
        self,
        channel_id: int,
        ids: List[int],
        expiry_by_user: dict,
        now: int,
    ) -> List[int]:
        """Evict cross-worker typing ghosts whose lease has expired.

        ``typing:channel:<id>`` is a Valkey SET shared by every worker.
        ``start_typing`` adds a member and refreshes the whole-key TTL, but a
        worker that dies without running ``stop_typing`` never removes its
        members. Sibling workers keep refreshing that shared TTL with their
        own frames, so the dead worker's members would otherwise survive
        indefinitely and render phantom typists on every sibling.

        The persisted ``pres_typing.expires_at`` is the per-member lease:
        ``start_typing`` refreshes it on every real write (the bounded 1s
        write coalescer only delays it, leaving a wide live margin under the
        6s typing timeout). A member with no backing row or an expired lease
        has no proof of life and is SREM'd from both shared sets on read.
        Inspection is capped at MAX_TYPING_ORPHANS_PER_CHECK members per call;
        members beyond the cap are not SREM'd so one read cannot be forced to
        scan an unbounded set. They are still only reported when the lease
        already fetched for them proves them live: ``expires_at`` comes from
        the same bounded per-id query for every member, so an expired tail
        entry (a crashed worker's ghost on a busy channel) must not render as
        a typist merely because the prune cap skipped it.
        """
        client = get_valkey_client()
        if client is None:
            return ids
        key = f"typing:channel:{channel_id}"
        limit = min(len(ids), MAX_TYPING_ORPHANS_PER_CHECK)
        live: List[int] = []
        for uid in ids[:limit]:
            expires_at = expiry_by_user.get(uid)
            if expires_at is not None and expires_at > now:
                live.append(uid)
                continue
            try:
                client.srem(key, str(uid))
                client.srem(f"typing:user:{uid}", str(channel_id))
            except Exception as e:
                logger.debug(f"Valkey stale typing member prune failed: {e}")
        live.extend(uid for uid in ids[limit:] if expiry_by_user.get(uid, 0) > now)
        return live

    def get_typing_users(self, channel_id: int) -> List[TypingIndicator]:
        """
        Get users currently typing in a channel.

        Args:
            channel_id: ID of the channel

        Returns:
            List of TypingIndicator objects
        """
        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    user_ids = client.smembers(f"typing:channel:{channel_id}")
                    if user_ids:
                        ids = [int(uid) for uid in user_ids]
                        # CORRECTNESS FIX: the Valkey set only stores member
                        # ids, not timestamps. Fetch the real started_at /
                        # expires_at rows from the DB (written by
                        # ``start_typing``) instead of fabricating values.
                        # Fetch in bounded chunks so a busy channel cannot
                        # exceed the backend placeholder ceiling, then union
                        # the chunk results before pruning expired ghosts.
                        rows: List[dict] = []
                        for start in range(0, len(ids), _TYPING_ID_CHUNK_SIZE):
                            chunk = ids[start : start + _TYPING_ID_CHUNK_SIZE]
                            placeholders = ",".join("?" * len(chunk))
                            rows.extend(
                                self._db.fetch_all(
                                    f"""SELECT * FROM pres_typing
                                        WHERE channel_id = ? AND user_id IN ({placeholders})""",
                                    (channel_id, *chunk),
                                )
                                or []
                            )
                        now = self._get_timestamp()
                        expiry_by_user = {
                            int(row["user_id"]): int(row["expires_at"]) for row in rows
                        }
                        live_ids = set(
                            self._prune_expired_typing_members(
                                channel_id, ids, expiry_by_user, now
                            )
                        )
                        live_rows = [
                            row for row in rows if int(row["user_id"]) in live_ids
                        ]
                        if live_rows:
                            return [
                                TypingIndicator(
                                    user_id=row["user_id"],
                                    channel_id=row["channel_id"],
                                    started_at=row["started_at"],
                                    expires_at=row["expires_at"],
                                )
                                for row in live_rows
                            ]
                except Exception as e:
                    logger.debug(f"Valkey get_typing_users failed: {e}")

        self._cleanup_expired_typing()
        rows = self._db.fetch_all(
            "SELECT * FROM pres_typing WHERE channel_id = ?", (channel_id,)
        )

        return [
            TypingIndicator(
                user_id=row["user_id"],
                channel_id=row["channel_id"],
                started_at=row["started_at"],
                expires_at=row["expires_at"],
            )
            for row in rows
        ]

    def get_user_typing_channels(self, user_id: int) -> List[int]:
        """
        Get all channels where a user is currently typing.

        Args:
            user_id: ID of the user

        Returns:
            List of channel IDs where user has active typing indicators
        """
        self._cleanup_expired_typing()

        rows = self._db.fetch_all(
            "SELECT channel_id FROM pres_typing WHERE user_id = ?", (user_id,)
        )

        return [row["channel_id"] for row in rows]

    def clear_all_typing(self, user_id: int) -> List[int]:
        """
        Clear all typing indicators for a user (used on disconnect).

        Args:
            user_id: ID of the user

        Returns:
            List of channel IDs that were cleared (empty when the
            authoritative shared teardown failed)
        """
        channels = self.get_user_typing_channels(user_id)

        # Authoritative shared teardown runs FIRST and gates every local
        # drop. Sibling workers read live typing state from these Valkey
        # sets, so swallowing a broker failure here used to leave this
        # user rendered as a phantom typist on every other worker while
        # this worker dropped its local write claims, deleted the backing
        # rows and reported every channel cleared. Fail closed: on any
        # broker error keep ALL local state and report zero channels
        # cleared so the disconnect can be retried.
        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    for cid in channels:
                        client.srem(f"typing:channel:{cid}", str(user_id))
                    client.delete(f"typing:user:{user_id}")
                except Exception as e:
                    logger.debug(f"Valkey clear_all_typing failed: {e}")
                    return []

        # Drop every claim for this user on disconnect so a reconnect burst
        # always re-establishes the backing DB rows.
        _typing_write_coalescer.invalidate(user_id=int(user_id))

        if channels:
            self._db.execute("DELETE FROM pres_typing WHERE user_id = ?", (user_id,))
            logger.debug(
                f"Cleared typing indicators for user {user_id} in {len(channels)} channels"
            )

        return channels
