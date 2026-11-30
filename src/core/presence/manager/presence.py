"""Presence query and focus operations mixin.

Handles fetching full presence information (including joined custom status
and activity), batch presence queries, last-seen updates, and transient
focused-channel state in Valkey.
"""

from typing import Any, Dict, List, Optional, cast

import utils.logger as logger
from src.core.database import (
    cache_set,
    cache_delete,
    valkey_available,
    get_cached_presence,
    get_valkey_client,
)

from .base import PresenceManagerBase
from ..models import Presence, UserStatus, CustomStatus, Activity, ActivityType


# Every ``IN (...)`` statement built by the bulk presence path binds one
# placeholder per user id. Large rosters (and fan-out audiences) can exceed the
# backend's 500-id budget and, on SQLite, the hard bound-variable cap. Chunking
# keeps each statement at or below that budget while preserving the caller's
# ordering in the returned list.
_PRESENCE_BULK_CHUNK_SIZE = 500


def _chunk_user_ids(user_ids: List[int]):
    """Yield bounded slices of ``user_ids``, preserving first-seen order."""
    for start in range(0, len(user_ids), _PRESENCE_BULK_CHUNK_SIZE):
        yield user_ids[start : start + _PRESENCE_BULK_CHUNK_SIZE]


class PresenceMixin(PresenceManagerBase):
    """Mixin providing presence query, batch, and focus operations."""

    def get_presence(self, user_id: int, use_cache: bool = True) -> Presence:
        """Get full presence information for a user with optimized database access."""
        if use_cache:
            cached = get_cached_presence(user_id)
            if cached:
                cs = cached.get("custom_status") if isinstance(cached, dict) else None
                if (
                    isinstance(cs, dict)
                    and cs.get("expires_at")
                    and self._get_timestamp() >= int(cs["expires_at"])
                ):
                    # The cached custom status has expired. Evict the stale
                    # entry and fall through to the DB path, which runs
                    # ``_cleanup_expired_custom_status`` so the expired status
                    # is purged rather than served to the caller.
                    cache_delete(f"presence:{user_id}")
                else:
                    try:
                        return self._dict_to_presence(cached)
                    except Exception:
                        # CORRECTNESS FIX: a cache entry written with an
                        # incompatible schema (e.g. by ``cache_presence``) must
                        # not crash presence lookups. Treat it as a miss and
                        # purge it so the next call rebuilds a valid entry.
                        cache_delete(f"presence:{user_id}")

        # Drop any custom status that has already expired before we read it,
        # so stale statuses never surface through REST reads or
        # ``get_visible_presence`` (which delegates to this method).
        self._cleanup_expired_custom_status(user_id)

        query = """
            SELECT
                p.status, p.last_seen, p.updated_at,
                cs.text as cs_text, cs.emoji as cs_emoji, cs.expires_at as cs_expires, cs.created_at as cs_created,
                a.activity_type, a.name as act_name, a.details as act_details, a.url as act_url,
                a.state as act_state, a.start_timestamp, a.end_timestamp,
                a.large_image, a.large_text, a.small_image, a.small_text
            FROM pres_presence p
            LEFT JOIN pres_custom_status cs ON p.user_id = cs.user_id
            LEFT JOIN pres_activity a ON p.user_id = a.user_id
            WHERE p.user_id = ?
        """
        row = self._db.fetch_one(query, (user_id,))

        if not row:
            presence = Presence(
                user_id=user_id,
                status=UserStatus.OFFLINE,
                custom_status=None,
                activity=None,
                last_seen=0,
                updated_at=0,
            )
        else:
            custom_status = None
            if row["cs_text"] or row["cs_emoji"]:
                custom_status = CustomStatus(
                    text=row["cs_text"],
                    emoji=row["cs_emoji"],
                    expires_at=row["cs_expires"],
                    created_at=row["cs_created"],
                )

            activity = None
            if row["act_name"]:
                activity = Activity(
                    activity_type=ActivityType(row["activity_type"]),
                    name=row["act_name"],
                    details=row["act_details"],
                    url=row["act_url"],
                    state=row["act_state"],
                    start_timestamp=row["start_timestamp"],
                    end_timestamp=row["end_timestamp"],
                    large_image=row["large_image"],
                    large_text=row["large_text"],
                    small_image=row["small_image"],
                    small_text=row["small_text"],
                )

            presence = Presence(
                user_id=user_id,
                status=UserStatus(row["status"]),
                custom_status=custom_status,
                activity=activity,
                last_seen=row["last_seen"],
                updated_at=row["updated_at"],
            )

        if valkey_available():
            presence = self._apply_focus(presence, user_id)

        if use_cache:
            try:
                cache_set(
                    f"presence:{user_id}",
                    self._presence_to_dict(presence),
                    ttl=self._presence_timeout_ms // 1000,
                )
            except Exception as e:
                logger.debug(f"Failed to cache presence for user {user_id}: {e}")

        return presence

    def _apply_focus(self, presence: Presence, user_id: int) -> Presence:
        """Merge transient focused-channel state from Valkey into presence."""
        if not valkey_available():
            return presence

        client = get_valkey_client()
        if not client:
            return presence

        try:
            focus = client.hgetall(f"presence:focus:{user_id}")
            if focus:
                focus_data = cast(Dict[Any, Any], focus)
                channel_value = focus_data.get("channel_id") or focus_data.get(
                    b"channel_id"
                )
                server_value = focus_data.get("server_id") or focus_data.get(
                    b"server_id"
                )
                if channel_value is not None:
                    presence.current_channel_id = int(channel_value) or None
                if server_value is not None:
                    presence.current_server_id = int(server_value) or None
        except Exception as server_error:
            # A malformed server id leaves the presence row without one.
            logger.debug(f"presence current_server_id parse failed: {server_error}")

        return presence

    def get_presences(self, user_ids: List[int]) -> List[Presence]:
        """Get presence information for multiple users efficiently with batch queries and Valkey caching."""
        if not user_ids:
            return []

        results_map: Dict[int, Presence] = {}
        # Track cache misses in a set: removing every cached uid from
        # a list made a fully-cached roster O(n**2) in linear scans.
        missing_ids = set(user_ids)

        try:
            from src.core.database.cache import get_bulk_presence

            cached_data = get_bulk_presence(user_ids)
            for uid, data in cached_data.items():
                try:
                    results_map[uid] = self._dict_to_presence(data)
                    missing_ids.discard(uid)
                except Exception as decode_error:
                    # A corrupt cache entry is re-read from the database below.
                    logger.debug(f"presence cache entry unreadable: {decode_error}")
        except Exception as e:
            logger.warning(f"Failed to fetch bulk presence from cache: {e}")

        if not missing_ids:
            return [results_map[uid] for uid in user_ids]

        # Resolve the cache misses with bounded ``IN (...)`` batches. One query
        # per chunk per backing table keeps the statement size constant even
        # for a roster larger than the 500-id budget; the alternative (one
        # ``get_presence`` call per member) cost several round trips per user.
        # Rebuild the miss list in the caller's first-seen order before
        # the bounded IN (...) batches.
        missing_ordered = [uid for uid in user_ids if uid in missing_ids]
        for chunk in _chunk_user_ids(missing_ordered):
            placeholders = ",".join("?" * len(chunk))
            presence_rows = self._db.fetch_all(
                f"SELECT * FROM pres_presence WHERE user_id IN ({placeholders})",
                tuple(chunk),
            )
            presence_map = {row["user_id"]: row for row in presence_rows}

            self._cleanup_expired_custom_status_batch(chunk)
            custom_rows = self._db.fetch_all(
                f"SELECT * FROM pres_custom_status WHERE user_id IN ({placeholders})",
                tuple(chunk),
            )
            custom_map = {row["user_id"]: row for row in custom_rows}

            activity_rows = self._db.fetch_all(
                f"SELECT * FROM pres_activity WHERE user_id IN ({placeholders})",
                tuple(chunk),
            )
            activity_map = {row["user_id"]: row for row in activity_rows}

            for uid in chunk:
                pres_row = presence_map.get(uid)
                if not pres_row:
                    presence = Presence(
                        user_id=uid,
                        status=UserStatus.OFFLINE,
                        custom_status=None,
                        activity=None,
                        last_seen=0,
                        updated_at=0,
                    )
                else:
                    cust_row = custom_map.get(uid)
                    custom_status = (
                        CustomStatus(
                            text=cust_row["text"],
                            emoji=cust_row["emoji"],
                            expires_at=cust_row["expires_at"],
                        )
                        if cust_row
                        else None
                    )

                    act_row = activity_map.get(uid)
                    activity = (
                        Activity(
                            activity_type=ActivityType(act_row["activity_type"]),
                            name=act_row["name"],
                            details=act_row["details"],
                            url=act_row["url"],
                            state=act_row["state"],
                            start_timestamp=act_row["start_timestamp"],
                            end_timestamp=act_row["end_timestamp"],
                            large_image=act_row["large_image"],
                            large_text=act_row["large_text"],
                            small_image=act_row["small_image"],
                            small_text=act_row["small_text"],
                            created_at=act_row["created_at"],
                        )
                        if act_row
                        else None
                    )

                    presence = Presence(
                        user_id=uid,
                        status=UserStatus(pres_row["status"]),
                        custom_status=custom_status,
                        activity=activity,
                        last_seen=pres_row["last_seen"],
                        updated_at=pres_row["updated_at"],
                    )

                # CORRECTNESS FIX: merge the transient focused-channel state into
                # each bulk result so the cached dict is schema-identical to the
                # one written by ``get_presence`` (focused channel/server would
                # otherwise be silently dropped from the cache).
                presence = self._apply_focus(presence, uid)

                results_map[uid] = presence

                try:
                    cache_set(
                        f"presence:{uid}",
                        self._presence_to_dict(presence),
                        ttl=self._presence_timeout_ms // 1000,
                    )
                except Exception as cache_error:
                    logger.debug(f"presence online-set add failed: {cache_error}")

        return [results_map[uid] for uid in user_ids]

    def _cleanup_expired_custom_status_batch(self, user_ids: List[int]) -> None:
        """Remove expired custom statuses for multiple users."""
        if not user_ids:
            return
        now = self._get_timestamp()
        for chunk in _chunk_user_ids(user_ids):
            placeholders = ",".join("?" * len(chunk))
            self._db.execute(
                f"DELETE FROM pres_custom_status WHERE user_id IN ({placeholders}) AND expires_at IS NOT NULL AND expires_at < ?",
                tuple(chunk) + (now,),
            )

    def update_last_seen(self, user_id: int) -> Presence:
        """Update user's last seen timestamp, throttled to once per 30s."""
        self._validate_user(user_id)
        now = self._get_timestamp()

        row = self._db.fetch_one(
            "SELECT last_seen FROM pres_presence WHERE user_id = ?", (user_id,)
        )
        if row and (now - row["last_seen"]) < 30000:
            return self._reseed_presence_cache(user_id)

        # Ensure a presence record exists (e.g. freshly registered users) so
        # the UPDATE below always touches a row and returns a real timestamp.
        self._ensure_presence_record(user_id)
        self._db.execute(
            "UPDATE pres_presence SET last_seen = ?, updated_at = ? WHERE user_id = ?",
            (now, now, user_id),
        )

        if valkey_available():
            try:
                client = get_valkey_client()
                if client and client.sismember("presence:online_users", str(user_id)):
                    client.expire(
                        "presence:online_users", self._presence_timeout_ms // 1000
                    )
            except Exception as cache_error:
                logger.debug(f"presence online-set remove failed: {cache_error}")

        # CORRECTNESS FIX: periodically evict stale members from the Valkey
        # online-users set so ghost entries cannot survive indefinitely just
        # because SOME member keeps heartbeating (the whole-set TTL refresh).
        try:
            self._revalidate_online_users_set()
        except Exception as e:
            logger.debug(f"Online set revalidation skipped: {e}")

        return self._reseed_presence_cache(user_id)

    def set_focused_channel(
        self,
        user_id: int,
        channel_id: Optional[int] = None,
        server_id: Optional[int] = None,
    ) -> bool:
        """
        Set user's currently focused channel/server for notification suppression.
        This is transient state stored ONLY in Valkey.
        """
        if not valkey_available():
            return False

        client = get_valkey_client()
        if not client:
            return False

        key = f"presence:focus:{user_id}"
        try:
            if channel_id is None:
                client.delete(key)
            else:
                # The two fields describe ONE focus transition. Writing them as
                # two separate HSET round trips let a sibling worker read (or
                # write) a torn (channel_id, server_id) pair: another worker's
                # competing focus update could interleave between them, leaving
                # a channel id from one update paired with a server id from
                # another. A concurrent channel_id=None clear could also land
                # between the two HSETs and be undone by the second one. Bundle
                # both fields into a single atomic HSET so readers on every node
                # see either the whole old focus or the whole new one, and the
                # last writer wins as a unit.
                client.hmset(
                    key,
                    {
                        "channel_id": str(channel_id),
                        "server_id": str(server_id or 0),
                    },
                )
                client.expire(key, 3600)

            cache_delete(f"presence:{user_id}")
            return True
        except Exception as e:
            logger.debug(f"Failed to set focused channel in Valkey: {e}")
            return False
