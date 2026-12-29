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

from .base import PresenceManagerBase, _plausible_last_seen_ms
from ..models import Presence, UserStatus, CustomStatus, Activity, ActivityType


# Every ``IN (...)`` statement built by the bulk presence path binds one
# placeholder per user id. Large rosters (and fan-out audiences) can exceed the
# backend's 500-id budget and, on SQLite, the hard bound-variable cap. Chunking
# keeps each statement at or below that budget while preserving the caller's
# ordering in the returned list.
_PRESENCE_BULK_CHUNK_SIZE = 500

# One EVAL reads the transient focus hash for a whole chunk. ``get_presences``
# used to issue one HGETALL per member, so a 200-member roster paid 200 serial
# shared-store round trips before it could render a single status (the
# per-member cache writes on a cold miss are a separate fan-out). The script
# returns a flat [channel_id, server_id, ...] array in KEYS order; an absent
# field is the empty string, which the Python side treats exactly like a
# missing hash field.
_FOCUS_BULK_LUA = r"""
local out = {}
for i = 1, #KEYS do
    out[#out + 1] = redis.call('HGET', KEYS[i], 'channel_id') or ''
    out[#out + 1] = redis.call('HGET', KEYS[i], 'server_id') or ''
end
return out
"""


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
                # ``expires_at`` is peer-written. The ``int()`` coercion here
                # sat OUTSIDE the try below: a string/NaN expiry raised an
                # uncaught ValueError/OverflowError on every presence read
                # (a permanent 500, never purged), and a float truncated
                # to an ``int()`` that still compared unexpired kept a
                # stale custom status alive. Only the plain int the
                # legitimate writer emits can expire the entry; anything
                # else fails the ``_dict_to_presence`` validation inside
                # the try and is purged as a corrupt miss.
                expires_at = cs.get("expires_at") if isinstance(cs, dict) else None
                if (
                    isinstance(expires_at, int)
                    and not isinstance(expires_at, bool)
                    and expires_at > 0
                    and self._get_timestamp() >= expires_at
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

    @staticmethod
    def _focus_text(value: Any) -> Any:
        """Decode an EVAL reply value; GLIDE may hand back bytes."""
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return value

    @staticmethod
    def _merge_focus(presence: Presence, channel_value: Any, server_value: Any) -> None:
        """Apply one focus pair to ``presence``, ignoring malformed values."""
        try:
            if channel_value is not None:
                presence.current_channel_id = int(channel_value) or None
            if server_value is not None:
                presence.current_server_id = int(server_value) or None
        except Exception as server_error:
            # A malformed server id leaves the presence row without one.
            logger.debug(f"presence current_server_id parse failed: {server_error}")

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
                self._merge_focus(presence, channel_value, server_value)
        except Exception as server_error:
            # A malformed server id leaves the presence row without one.
            logger.debug(f"presence current_server_id parse failed: {server_error}")

        return presence

    def _apply_focus_bulk(self, presences: Dict[int, Presence]) -> None:
        """Merge focus for a chunk in ONE shared-store round trip.

        The bulk presence reader is used by the member roster, gateway
        fan-out and DM hydration. Before this helper it called
        ``_apply_focus`` once per user, so the focus read alone scaled with
        the page size even though it is transient notification-suppression
        state. Clients with ``eval_lua`` (the production Valkey client) read
        every hash in one script; limited/legacy clients keep the per-key
        fallback, and a failed EVAL falls back rather than dropping focus.
        """
        if not presences or not valkey_available():
            return

        client = get_valkey_client()
        if not client:
            return

        user_ids = list(presences)
        keys = [f"presence:focus:{uid}" for uid in user_ids]
        eval_lua = getattr(client, "eval_lua", None)
        values: Any = None
        if callable(eval_lua):
            try:
                values = eval_lua(_FOCUS_BULK_LUA, keys=keys)
            except Exception as bulk_error:
                logger.debug(f"bulk presence focus read failed: {bulk_error}")
                values = None

        try:
            flat: List[Any] = list(values) if values is not None else []
        except TypeError:
            flat = []
        if len(flat) >= 2 * len(user_ids):
            for index, uid in enumerate(user_ids):
                channel_value = self._focus_text(flat[2 * index]) or None
                server_value = self._focus_text(flat[2 * index + 1]) or None
                self._merge_focus(presences[uid], channel_value, server_value)
            return

        if values is not None:
            # A short reply cannot be mapped positionally without attaching one
            # member's focus to another; fall back to the isolated per-key read.
            logger.debug("bulk presence focus reply was shorter than the key set")

        # Preserve the old behaviour for clients without EVAL (and on an EVAL
        # failure): one bounded HGETALL per key, each failure isolated.
        for uid, key in zip(user_ids, keys):
            try:
                focus = client.hgetall(key)
            except Exception as server_error:
                logger.debug(f"presence current_server_id parse failed: {server_error}")
                continue
            if not focus:
                continue
            focus_data = cast(Dict[Any, Any], focus)
            self._merge_focus(
                presences[uid],
                focus_data.get("channel_id") or focus_data.get(b"channel_id"),
                focus_data.get("server_id") or focus_data.get(b"server_id"),
            )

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

        # Resolve the cache misses with bounded ``IN (...)`` batches. The
        # three per-table reads (presence, custom status, activity) are folded
        # into ONE joined statement per chunk: all three tables are keyed by
        # the same ``user_id``, so the join is one indexed lookup per id and
        # yields exactly the rows the separate reads returned. A roster of N
        # members therefore costs one statement per backing store instead of
        # three (three network round trips per chunk on a remote database),
        # while each statement stays bounded by the 500-id budget below.
        # Rebuild the miss list in the caller's first-seen order before
        # the bounded IN (...) batches.
        missing_ordered = [uid for uid in user_ids if uid in missing_ids]
        for chunk in _chunk_user_ids(missing_ordered):
            placeholders = ",".join("?" * len(chunk))
            # Purge expired custom statuses before reading, exactly as the
            # per-table reads did, so an expired status is never served.
            self._cleanup_expired_custom_status_batch(chunk)
            rows = self._db.fetch_all(
                f"""
                SELECT
                    p.user_id,
                    p.status, p.last_seen, p.updated_at,
                    cs.user_id AS cs_user_id, cs.text AS cs_text,
                    cs.emoji AS cs_emoji, cs.expires_at AS cs_expires,
                    a.user_id AS act_user_id, a.activity_type, a.name AS act_name,
                    a.details AS act_details, a.url AS act_url,
                    a.state AS act_state, a.start_timestamp, a.end_timestamp,
                    a.large_image, a.large_text, a.small_image, a.small_text,
                    a.created_at AS act_created
                FROM pres_presence p
                LEFT JOIN pres_custom_status cs ON p.user_id = cs.user_id
                LEFT JOIN pres_activity a ON p.user_id = a.user_id
                WHERE p.user_id IN ({placeholders})
                """,
                tuple(chunk),
            )
            row_map = {row["user_id"]: row for row in rows}
            chunk_presences: Dict[int, Presence] = {}

            for uid in chunk:
                row = row_map.get(uid)
                if not row:
                    presence = Presence(
                        user_id=uid,
                        status=UserStatus.OFFLINE,
                        custom_status=None,
                        activity=None,
                        last_seen=0,
                        updated_at=0,
                    )
                else:
                    # The joined user_id columns act as row-existence markers:
                    # a NULL means that table had no row for this user, the
                    # same branch the per-table maps took.
                    custom_status = (
                        CustomStatus(
                            text=row["cs_text"],
                            emoji=row["cs_emoji"],
                            expires_at=row["cs_expires"],
                        )
                        if row["cs_user_id"] is not None
                        else None
                    )

                    activity = (
                        Activity(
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
                            created_at=row["act_created"],
                        )
                        if row["act_user_id"] is not None
                        else None
                    )

                    presence = Presence(
                        user_id=uid,
                        status=UserStatus(row["status"]),
                        custom_status=custom_status,
                        activity=activity,
                        last_seen=row["last_seen"],
                        updated_at=row["updated_at"],
                    )

                chunk_presences[uid] = presence

            # CORRECTNESS FIX: merge the transient focused-channel state into
            # each bulk result so the cached dict is schema-identical to the
            # one written by ``get_presence`` (focused channel/server would
            # otherwise be silently dropped from the cache). One EVAL covers
            # the whole chunk instead of one HGETALL per member.
            self._apply_focus_bulk(chunk_presences)

            for uid in chunk:
                presence = chunk_presences[uid]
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
        # ``last_seen`` is peer-written. A far-future stamp keeps
        # ``now - last_seen`` negative, so the throttle would skip the rewrite
        # forever and the corrupt value would keep pinning the user online on
        # every worker; only a plausible stamp counts as recently written.
        persisted = _plausible_last_seen_ms(row["last_seen"], now) if row else None
        if persisted is not None and (now - persisted) < 30000:
            # Even when the DB write is throttled, the heartbeat is the only
            # periodic signal that can repair a shared online index which lost
            # this member (broker flush/eviction, sibling startup sweep).
            self._reconcile_online_membership(user_id)
            return self._reseed_presence_cache(user_id)

        # Ensure a presence record exists (e.g. freshly registered users) so
        # the UPDATE below always touches a row and returns a real timestamp.
        self._ensure_presence_record(user_id)
        self._db.execute(
            "UPDATE pres_presence SET last_seen = ?, updated_at = ? WHERE user_id = ?",
            (now, now, user_id),
        )

        # Re-assert shared-index membership, not just its TTL: a live member
        # missing from the set would otherwise stay missing forever.
        self._reconcile_online_membership(user_id)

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
