"""Status operations mixin.

Handles setting, getting, and clearing user online status
with Valkey caching for high-speed lookups.
"""

from typing import List, Union

import utils.logger as logger
from src.core.database import (
    cache_set,
    valkey_available,
    get_valkey_client,
)

from src.core.database.valkey_client.lock import (
    LeaseLostError,
    RenewingLease,
)

from src.core.security.hardening import HardeningViolation

from .base import PresenceManagerBase
from ..models import Presence, UserStatus
from ..exceptions import InvalidStatusError
from ..validation import validate_status


#: Upper bound on how many members of the cross-worker ``presence:online_users``
#: SET one revalidation pass inspects. The whole-set TTL is refreshed by ANY
#: member's heartbeat, so a crashed worker's ghosts survive while siblings keep
#: pushing the TTL out. Reading/pruning every member in one pass turned one
#: large shared set into an O(all users) worker scan and a single broker command
#: that grew with the whole deployment. Capping inspection keeps a pass
#: O(bounded); members past the cap are left for a later pass (SMEMBERS order is
#: not stable across calls, so every member is eventually inspected).
MAX_ONLINE_REVALIDATION_MEMBERS = 256
#: Maximum ids packed into one SREM command. Keeps the broker command bounded
#: even if the inspection cap above is raised for a larger deployment.
_ONLINE_REVALIDATION_SREM_CHUNK = 100


class StatusMixin(PresenceManagerBase):
    """Mixin providing online status operations."""

    # Timestamp (ms) of the last ghost-entry revalidation of the Valkey
    # online-users set. Class-level so it throttles once per process.
    _online_set_revalidated_at: int = 0

    #: Statuses that make a user discoverable through the shared online index.
    _ONLINE_INDEX_STATUSES = (UserStatus.ONLINE, UserStatus.IDLE, UserStatus.DND)

    def _reconcile_online_membership(self, user_id: int) -> None:
        """Keep ``presence:online_users`` truthful for one connected user.

        The shared online index is written only on a status *transition*
        (``_update_valkey_presence``), while its whole-key TTL is extended by
        any member's heartbeat. A member can therefore vanish from the index
        without an OFFLINE transition -- broker restart/flush, key eviction
        under memory pressure, a bounded ghost prune racing the heartbeat, or
        a sibling worker's startup sweep -- and a still-connected user would
        never be re-added: the old heartbeat path only called ``EXPIRE`` when
        ``SISMEMBER`` was already true. Online friend/member queries then
        omit that user indefinitely even though their connection is healthy.

        A heartbeat is the one periodic signal every connection sends, so
        reconcile the index against the authoritative persisted status here:
        extend the TTL when the member is present, re-add it for a live
        status, and drop it for invisible/offline. Bounded to one membership
        probe (plus one status read only on the repair path).
        """
        if not valkey_available():
            return
        client = get_valkey_client()
        if not client:
            return
        key = "presence:online_users"
        member = str(user_id)
        ttl = self._presence_timeout_ms // 1000
        try:
            if client.sismember(key, member):
                client.expire(key, ttl)
                return
            if self.get_status(user_id) in self._ONLINE_INDEX_STATUSES:
                client.sadd(key, member)
                client.expire(key, ttl)
            else:
                # A heartbeat must never keep an invisible/offline user
                # discoverable through the shared index.
                client.srem(key, member)
        except Exception as e:
            logger.debug(f"Presence online-index reconciliation failed: {e}")

    def _update_valkey_presence(self, user_id: int, status: str) -> None:
        """Update online users set in Valkey for high-speed lookups."""
        if not valkey_available():
            return

        client = get_valkey_client()
        if not client:
            return

        try:
            key = "presence:online_users"
            if status in ("online", "idle", "dnd"):
                client.sadd(key, str(user_id))
                # CORRECTNESS FIX: without a TTL the online-users set grows
                # unbounded and retains stale entries after a server restart
                # or a dropped connection that never sent OFFLINE. Refresh a
                # bounded TTL on every add so the index self-heals.
                client.expire(key, self._presence_timeout_ms // 1000)
            else:
                client.srem(key, str(user_id))
                # A focus entry's TTL is refreshed by every focus SET and is
                # otherwise released only by an explicit channel_id=None. A
                # stale/lagging focus frame on a sibling worker can therefore
                # re-SET + EXPIRE the key after this user went OFFLINE, reviving
                # hour-long notification-suppression state for a user who is no
                # longer present. The OFFLINE transition owns focus teardown.
                client.delete(f"presence:focus:{user_id}")
                # The cached presence snapshot (``presence:{user_id}``)
                # holds derived status text, custom status and activity and
                # is re-written with a fresh TTL by every status/activity/
                # heartbeat write. Leaving it warm across an OFFLINE
                # transition lets a delayed sibling frame re-write it with
                # a fresh TTL, keeping that derived state alive for a user
                # who is no longer present. OFFLINE owns its teardown too.
                client.delete(f"presence:{user_id}")
        except Exception as e:
            logger.debug(f"Failed to update online users set: {e}")

    def _revalidate_online_users_set(self) -> None:
        """Periodically evict stale members from the Valkey online-users set.

        CORRECTNESS FIX: the whole-set TTL is refreshed whenever ANY member
        heartbeats, so stale member IDs could survive indefinitely as long as
        one user stayed online and every reader trusted the set exclusively.
        Piggybacked on the heartbeat/update path, this revalidates members at
        most once per minute against the persisted presence rows: a member is
        only kept when its status is live AND its last_seen is within the
        presence timeout. Everything else is SREM'd.
        """
        now = self._get_timestamp()
        if now - StatusMixin._online_set_revalidated_at < 60000:
            return

        if not valkey_available():
            return

        client = get_valkey_client()
        if not client:
            return

        StatusMixin._online_set_revalidated_at = now

        try:
            members = client.smembers("presence:online_users")
            if not members:
                return

            candidate_ids: List[int] = []
            for raw in members:
                try:
                    candidate_ids.append(int(raw))
                except (TypeError, ValueError):
                    continue
            if not candidate_ids:
                return

            cutoff = now - self._presence_timeout_ms
            valid_ids: set = set()
            # Inspect only a bounded prefix of the cross-worker set per pass
            # instead of every member. DB lease checks stay chunked (500) and
            # the number of queries per pass is now bounded too.
            inspected = candidate_ids[:MAX_ONLINE_REVALIDATION_MEMBERS]
            chunk_size = 500
            for start in range(0, len(inspected), chunk_size):
                chunk = inspected[start : start + chunk_size]
                placeholders = ",".join("?" * len(chunk))
                rows = self._db.fetch_all(
                    f"""SELECT user_id FROM pres_presence
                        WHERE user_id IN ({placeholders})
                        AND status IN ('online', 'idle', 'dnd')
                        AND last_seen >= ?""",
                    tuple(chunk) + (cutoff,),
                )
                valid_ids.update(row["user_id"] for row in rows)

            stale = [uid for uid in inspected if uid not in valid_ids]
            if stale:
                # Chunk the prune: one SREM carrying every stale id can blow the
                # broker's argument-size limit on a large shared set. Emit
                # bounded batches instead of a single unbounded command.
                for start in range(0, len(stale), _ONLINE_REVALIDATION_SREM_CHUNK):
                    batch = [
                        str(uid)
                        for uid in stale[
                            start : start + _ONLINE_REVALIDATION_SREM_CHUNK
                        ]
                    ]
                    client.srem("presence:online_users", *batch)
                logger.debug(
                    f"Revalidated online-users set; evicted {len(stale)} stale members"
                )
        except Exception as e:
            logger.debug(f"Online-users set revalidation failed: {e}")

    def sweep_all_offline(self) -> int:
        """Mark every persisted presence row offline (startup crash recovery).

        Runs under a short-lived distributed lock so multi-worker deployments
        don't have every worker sweeping (and racing each other's presence
        writes / the Valkey index) simultaneously. Exactly one worker performs
        the sweep; on single-node deployments the lock is free and the ghost
        cleanup still happens. The lock's TTL is refreshed on a bounded
        schedule while the sweep runs: a bare TTL could expire underneath a
        slow sweep and let a second worker sweep the same rows. A failed
        refresh fails closed (no further writes under a stale claim). Returns
        the number of rows transitioned out of a live status (0 when another
        worker holds the lock or the lease was lost).
        """
        lock_key = "presence:startup_sweep"
        client = get_valkey_client() if valkey_available() else None
        lease = None

        if client is not None:
            acquirer = getattr(client, "acquire_lock", None)
            if callable(acquirer):
                try:
                    lock_token = acquirer(lock_key, timeout=5.0, lock_timeout=15000)
                except Exception as e:
                    logger.debug(f"Presence sweep lock acquisition failed: {e}")
                    lock_token = None
                if lock_token is None:
                    logger.info(
                        "Presence startup sweep skipped: another worker is sweeping"
                    )
                    return 0
                # Keep the 15s lease alive while the (potentially long) DB
                # sweep runs. Clients without renew_lock keep the old path.
                lease = RenewingLease(
                    client,
                    lock_key,
                    lock_token,
                    15000,
                    heartbeat=callable(getattr(client, "renew_lock", None)),
                )

        try:
            count = self._sweep_all_offline_locked(lease=lease)
            if lease is not None:
                lease.check()
            return count
        except LeaseLostError as e:
            logger.warning(f"Presence startup sweep aborted: {e}")
            return 0
        finally:
            if lease is not None:
                lease.release()

    def _sweep_all_offline_locked(self, lease=None) -> int:
        """Lock-held body of :meth:`sweep_all_offline`."""
        count = 0
        try:
            result = self._db.execute(
                "UPDATE pres_presence SET status = ?, updated_at = ? WHERE status != ?",
                (
                    UserStatus.OFFLINE.value,
                    self._get_timestamp(),
                    UserStatus.OFFLINE.value,
                ),
            )
            count = getattr(result, "rowcount", 0) or 0
        except Exception as e:
            logger.warning(f"Presence startup sweep DB update failed: {e}")

        if lease is not None:
            try:
                lease.check()
            except LeaseLostError:
                logger.warning(
                    "Presence startup sweep lost its lease; skipping cache clear"
                )
                return count

        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    client.delete("presence:online_users")
                except Exception as e:
                    logger.debug(f"Presence startup sweep cache clear failed: {e}")

        logger.info(f"Presence startup sweep marked {count} presence rows offline")
        return count

    def set_status(self, user_id: int, status: Union[UserStatus, str]) -> Presence:
        """
        Set user's status.

        Args:
            user_id: ID of the user
            status: New status (online, idle, dnd, offline)

        Returns:
            Updated Presence
        """
        self._validate_user(user_id)

        try:
            status = validate_status(status)
        except (HardeningViolation, TypeError) as exc:
            raise InvalidStatusError(f"Invalid status value: {status}") from exc

        # A status PUT is frequently repeated with the same value (client
        # reconnects, UI re-submits, dropped-response retries). Without this
        # guard a no-op rewrites the unchanged row, bumps its timestamps,
        # forces an uncached full presence re-read and reseeds the cache on
        # every request. last_seen is maintained by the dedicated throttled
        # and coalesced heartbeat path, so skipping the rewrite loses no
        # liveness. Keep the online-index refresh below: it refreshes the
        # set TTL that keeps REST-only clients discoverable.
        current = self._db.fetch_one(
            "SELECT status FROM pres_presence WHERE user_id = ?", (user_id,)
        )
        if current is not None and current["status"] == status.value:
            if valkey_available():
                self._update_valkey_presence(user_id, status.value)
            return self.get_presence(user_id, use_cache=True)

        now = self._get_timestamp()

        result = self._db.execute(
            "UPDATE pres_presence SET status = ?, last_seen = ?, updated_at = ? WHERE user_id = ?",
            (status.value, now, now, user_id),
        )

        if result.rowcount == 0:
            self._ensure_presence_record(user_id)
            self._db.execute(
                "UPDATE pres_presence SET status = ?, last_seen = ?, updated_at = ? WHERE user_id = ?",
                (status.value, now, now, user_id),
            )

        presence = self.get_presence(user_id, use_cache=False)
        try:
            cache_set(
                f"presence:{user_id}",
                self._presence_to_dict(presence),
                ttl=self._presence_timeout_ms // 1000,
            )
        except Exception as e:
            logger.debug(f"Failed to cache presence for user {user_id}: {e}")
        if valkey_available():
            self._update_valkey_presence(user_id, status.value)

        logger.debug(f"User {user_id} status set to {status.value}")
        return presence

    def get_status(self, user_id: int) -> UserStatus:
        """Get user's current status."""
        row = self._db.fetch_one(
            "SELECT status FROM pres_presence WHERE user_id = ?", (user_id,)
        )

        if not row:
            return UserStatus.OFFLINE

        try:
            return UserStatus(row["status"])
        except ValueError:
            return UserStatus.OFFLINE

    def clear_status(self, user_id: int) -> Presence:
        """Clear user's status (set to offline)."""
        return self.set_status(user_id, UserStatus.OFFLINE)
