"""Status operations mixin.

Handles setting, getting, and clearing user online status
with Valkey caching for high-speed lookups.
"""

from typing import Any, List, Union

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

from .base import (
    PresenceManagerBase,
    PRESENCE_MAX_CLOCK_SKEW_MS,
    _DEFAULT_UPDATE_INTERVAL_MS,
)
from ..models import Presence, UserStatus
from ..exceptions import InvalidStatusError
from ..validation import validate_status


#: Upper bound on how many members of the cross-worker ``presence:online_users``
#: SET one revalidation pass inspects. The whole-set TTL is refreshed by ANY
#: member's heartbeat, so a crashed worker's ghosts survive while siblings keep
#: pushing the TTL out. Reading/pruning every member in one pass turned one
#: large shared set into an O(all users) worker scan and a single broker command
#: that grew with the whole deployment. Capping inspection keeps a pass
#: O(bounded); members past the cap are left for a later pass, and the SSCAN
#: cursor carried across passes covers the set incrementally.
MAX_ONLINE_REVALIDATION_MEMBERS = 256
#: Maximum ids packed into one SREM command. Keeps the broker command bounded
#: even if the inspection cap above is raised for a larger deployment.
_ONLINE_REVALIDATION_SREM_CHUNK = 100
#: Members requested per bounded SSCAN page over ``presence:online_users``.
#: SCAN ``count`` is a hint, so this bounds the requested page rather than the
#: broker's exact reply; the inspection cap above still bounds DB work.
_ONLINE_REVALIDATION_SCAN_PAGE = 128
#: SSCAN pages walked per revalidation pass. The cursor is carried across
#: passes, so a deployment-wide SET is covered incrementally instead of being
#: transferred whole on every pass.
_ONLINE_REVALIDATION_SCAN_PAGES = 2
#: Ids bound per chunk by the startup sweep's stale-row SELECT/UPDATE. Keeps
#: every statement under the backend placeholder ceiling on a large shared
#: table; the sweep re-selects until no stale rows remain.
_STARTUP_SWEEP_CHUNK_SIZE = 500


def _bounded_online_members(client: Any) -> set:
    """Return one bounded SSCAN walk of the shared ``presence:online_users`` SET.

    The SET holds every online user in the deployment, so a full SMEMBERS on
    the heartbeat path transfers and allocates the whole index on every
    worker. Walk it with SSCAN instead, a bounded number of pages per pass;
    the cursor lives on :class:`StatusMixin` so the next pass resumes where
    this one stopped and every member is eventually inspected.

    A client with no SSCAN surface yields an empty set: the whole-set
    SMEMBERS read this replaces is exactly the unbounded transfer the bound
    exists to prevent, so there is deliberately no legacy fallback to it.
    """
    scan = getattr(client, "sscan", None)
    if not callable(scan):
        return set()
    sscan: Any = scan
    members: set = set()
    cursor = StatusMixin._online_set_scan_cursor
    for _ in range(_ONLINE_REVALIDATION_SCAN_PAGES):
        raw_cursor, batch = sscan(
            "presence:online_users", cursor, count=_ONLINE_REVALIDATION_SCAN_PAGE
        )
        for member in batch or ():
            members.add(str(member))
        done = raw_cursor in (0, "0", b"0")
        cursor = b"0" if done else raw_cursor
        if done:
            break
    StatusMixin._online_set_scan_cursor = cursor
    return members


class StatusMixin(PresenceManagerBase):
    """Mixin providing online status operations."""

    # Timestamp (ms) of the last ghost-entry revalidation of the Valkey
    # online-users set. Class-level so it throttles once per process.
    _online_set_revalidated_at: int = 0

    #: Revalidation throttle (ms) resolved from ``presence.update_interval_ms``
    #: by ``PresenceManagerBase.__init__``. The class-level default keeps
    #: hand-built harnesses (which skip the constructor) on the documented
    #: default instead of crashing.
    _update_interval_ms: int = _DEFAULT_UPDATE_INTERVAL_MS

    #: Cursor of the incremental bounded SSCAN over the shared online SET.
    #: Class-level so consecutive revalidation passes resume the same walk.
    _online_set_scan_cursor: object = b"0"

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
        most once per ``presence.update_interval_ms`` (bounded in ``base.py``;
        60000 ms by default) against the persisted presence rows: a member is
        only kept when its status is live AND its last_seen is within the
        presence timeout. Everything else is SREM'd.

        The SET is read through a bounded SSCAN walk
        (``_bounded_online_members``), never a whole-set SMEMBERS: the shared
        index holds every online user in the deployment and this runs on
        every worker.
        """
        now = self._get_timestamp()
        if now - StatusMixin._online_set_revalidated_at < self._update_interval_ms:
            return

        if not valkey_available():
            return

        client = get_valkey_client()
        if not client:
            return

        StatusMixin._online_set_revalidated_at = now

        try:
            members = _bounded_online_members(client)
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
            # A far-future peer stamp (corrupt clock/write) always satisfies
            # ``last_seen >= cutoff`` until the clock catches up, so it would
            # look live forever. Reject anything beyond the bounded skew
            # horizon so a ghost cannot survive revalidation.
            ceiling = now + PRESENCE_MAX_CLOCK_SKEW_MS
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
                        AND last_seen >= ? AND last_seen <= ?""",
                    tuple(chunk) + (cutoff, ceiling),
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
        """Mark stale persisted presence rows offline (startup crash recovery).

        Only rows with no heartbeat within the presence timeout are reset --
        see ``_sweep_all_offline_locked`` for why sweeping every live-status
        row is unsafe when a worker joins a live deployment. Runs under a
        short-lived distributed lock so multi-worker deployments don't have
        every worker sweeping (and racing each other's presence writes / the
        Valkey index) simultaneously. Exactly one worker performs the sweep;
        on single-node deployments the lock is free and the ghost cleanup
        still happens. The lock's TTL is refreshed on a bounded schedule
        while the sweep runs: a bare TTL could expire underneath a slow
        sweep and let a second worker sweep the same rows. A failed refresh
        fails closed (no further writes under a stale claim). Returns the
        number of stale rows transitioned out of a live status (0 when
        another worker holds the lock or the lease was lost).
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

    def _clear_swept_shared_state(self, client, user_ids: List[int]) -> None:
        """Drop shared-store state for swept users (online index + snapshots).

        Only the swept ids are removed: live sibling members stay in the
        shared ``presence:online_users`` SET, and their cached snapshots
        stay warm. Deleting the whole index here (the old behavior) knocked
        every live sibling out of online queries until their next heartbeat
        reconciled membership.
        """
        srem = getattr(client, "srem", None)
        if callable(srem):
            for start in range(0, len(user_ids), _ONLINE_REVALIDATION_SREM_CHUNK):
                batch = [
                    str(uid)
                    for uid in user_ids[start : start + _ONLINE_REVALIDATION_SREM_CHUNK]
                ]
                try:
                    srem("presence:online_users", *batch)
                except Exception as e:
                    logger.debug(f"Presence startup sweep index clear failed: {e}")
        delete = getattr(client, "delete", None)
        if callable(delete):
            for uid in user_ids:
                for key in (f"presence:{uid}", f"presence:focus:{uid}"):
                    try:
                        delete(key)
                    except Exception as e:
                        logger.debug(
                            f"Presence startup sweep snapshot clear failed: {e}"
                        )

    def _sweep_all_offline_locked(self, lease=None) -> int:
        """Lock-held body of :meth:`sweep_all_offline`.

        Only rows whose per-member liveness lease has expired are swept:
        ``last_seen`` older than the presence timeout proves no live
        heartbeat backs the row. Resetting every live-status row instead
        made a worker that joins (or one worker's rolling restart in a
        multi-worker deployment) mark every user connected to a sibling
        worker OFFLINE in the shared DB and delete the shared
        ``presence:online_users`` index. Siblings' still-live connections
        never re-assert status, so their users stayed offline until they
        reconnected, even though their sockets were healthy. The startup
        lock only serialized simultaneous sweeps; it cannot distinguish
        "the whole cluster restarted" from "one more worker joined".
        Stale-only sweeping keeps the crash recovery (a dead process's rows
        age past the timeout and are reset here; lease-checked reads prune
        them in the meantime) without touching live siblings.
        """
        now = self._get_timestamp()
        cutoff = now - self._presence_timeout_ms
        # ``last_seen`` is peer-written: a stamp beyond the bounded skew
        # horizon is corrupt, not proof of life. Without the upper arm a
        # far-future value never satisfies ``last_seen < cutoff``, so a dead
        # worker's row would survive every sweep while its ghost stayed in the
        # shared online index.
        ceiling = now + PRESENCE_MAX_CLOCK_SKEW_MS
        offline = UserStatus.OFFLINE.value
        client = get_valkey_client() if valkey_available() else None
        count = 0
        while True:
            if lease is not None:
                try:
                    lease.check()
                except LeaseLostError:
                    logger.warning(
                        "Presence startup sweep lost its lease; "
                        f"stopping after {count} rows"
                    )
                    return count
            try:
                rows = self._db.fetch_all(
                    "SELECT user_id FROM pres_presence "
                    "WHERE status != ? AND (last_seen < ? OR last_seen > ?) "
                    "ORDER BY user_id LIMIT ?",
                    (offline, cutoff, ceiling, _STARTUP_SWEEP_CHUNK_SIZE),
                )
            except Exception as e:
                logger.warning(f"Presence startup sweep DB read failed: {e}")
                break
            if not rows:
                break
            swept_ids: List[int] = []
            for row in rows:
                try:
                    swept_ids.append(int(row["user_id"]))
                except (TypeError, ValueError, KeyError):
                    continue
            if not swept_ids:
                break
            try:
                placeholders = ",".join("?" * len(swept_ids))
                # Re-state the stale predicate on the UPDATE so a row
                # heartbeated by a sibling between SELECT and UPDATE is
                # never clobbered.
                result = self._db.execute(
                    f"UPDATE pres_presence SET status = ?, updated_at = ? "
                    f"WHERE user_id IN ({placeholders}) "
                    f"AND status != ? AND (last_seen < ? OR last_seen > ?)",
                    (offline, now, *swept_ids, offline, cutoff, ceiling),
                )
                chunk_count = getattr(result, "rowcount", 0) or 0
            except Exception as e:
                logger.warning(f"Presence startup sweep DB update failed: {e}")
                break
            count += chunk_count
            if client is not None and chunk_count:
                # Clear shared state ONLY for users this pass actually
                # swept. ``swept_ids`` is the pre-UPDATE snapshot: a
                # sibling heartbeat landing between that SELECT and the
                # guarded UPDATE revives its row (fresh ``last_seen``),
                # so on a partial chunk the snapshot overstates what was
                # swept. Clearing the whole snapshot would SREM the live
                # sibling from ``presence:online_users`` and delete its
                # presence/focus snapshots even though its DB row was
                # never clobbered -- and the focus snapshot is only
                # rewritten on the next focus change, so that loss does
                # not self-heal on heartbeat. When every selected id was
                # updated (rowcount == snapshot size) the snapshot IS the
                # swept set; on a partial chunk, re-read which selected
                # rows are now offline+stale and clear only those. A
                # failed re-read fails closed (clear nothing this pass;
                # snapshots carry TTLs and the online set is revalidated
                # on heartbeat).
                actually_swept = swept_ids
                if chunk_count < len(swept_ids):
                    try:
                        confirmed = self._db.fetch_all(
                            f"SELECT user_id FROM pres_presence "
                            f"WHERE user_id IN ({placeholders}) "
                            f"AND status = ? AND (last_seen < ? OR last_seen > ?)",
                            (*swept_ids, offline, cutoff, ceiling),
                        )
                        actually_swept = []
                        for row in confirmed or []:
                            try:
                                actually_swept.append(int(row["user_id"]))
                            except (TypeError, ValueError, KeyError):
                                continue
                    except Exception as e:
                        logger.warning(
                            f"Presence startup sweep swept-set re-read failed: {e}"
                        )
                        actually_swept = []
                if actually_swept:
                    self._clear_swept_shared_state(client, actually_swept)
            # Updated rows no longer match the stale predicate, so the next
            # SELECT advances to the remaining stale rows. A chunk that
            # matched nothing was revived between SELECT and UPDATE; stop
            # rather than spin -- the next sweep/read lease-check revisits
            # any rows still genuinely stale.
            if not chunk_count:
                break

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
