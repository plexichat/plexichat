"""Online query operations mixin.

Handles queries for online friends and server members using Valkey
set intersection for high-speed lookups with database fallback.
"""

from typing import Any, List, cast

import utils.logger as logger
from src.core.database import (
    valkey_available,
    get_valkey_client,
)

from .base import PresenceManagerBase, PRESENCE_MAX_CLOCK_SKEW_MS
from ..models import UserStatus


# The DB fallback below binds one parameter per user id. Both inputs are
# attacker-growable: a server roster grows with every account that joins, and
# a friend list grows with every accepted request. The @here fan-out reaches
# ``get_online_server_members`` with user_id=0 on a normal message send, so a
# single large roster used to build one ``user_id IN (?, ?, ...)`` with no
# ceiling and crossed SQLite's bind-variable cap, failing the whole send.
# Chunk well under both SQLite and Postgres parameter ceilings; the union of
# the chunk results is identical to the original single statement.
_ONLINE_ID_CHUNK_SIZE = 500


def _iter_online_id_chunks(ids):
    """Yield bounded slices of ``ids`` for ``IN (...)`` binding."""
    for start in range(0, len(ids), _ONLINE_ID_CHUNK_SIZE):
        yield ids[start : start + _ONLINE_ID_CHUNK_SIZE]


#: Upper bound on how many candidate ids present in the cross-worker
#: ``presence:online_users`` SET an online query may lease-check and prune
#: per call. Any live member's heartbeat refreshes the whole-key TTL, so a
#: crashed worker's user would otherwise survive as a phantom on every
#: sibling. Bounding inspection keeps cleanup O(bounded) per read; members
#: beyond the cap are left untouched.
MAX_ONLINE_QUERY_ORPHANS_PER_CHECK = 64
#: Maximum number of ids bound per proof-of-life query (below SQLite's cap).
_ONLINE_LEASE_CHUNK = 500
_ONLINE_USERS_KEY = "presence:online_users"


class OnlineQueryMixin(PresenceManagerBase):
    """Mixin providing online friend and server member queries."""

    @staticmethod
    def _smismember_chunk(client, members: List[str]) -> List[bool]:
        """One SMISMEMBER round trip, tolerating the varargs calling form.

        The production wrapper and GLIDE take a member list. A client
        exposing the redis-py varargs form instead answers a list call
        with a single flag, which the length check detects and retries
        in that form; a wrong-arity TypeError takes the same path.
        """
        smismember = client.smismember
        try:
            flags = smismember(_ONLINE_USERS_KEY, members)
        except TypeError:
            flags = smismember(_ONLINE_USERS_KEY, *members)
        if isinstance(flags, bool):
            flags = [flags]
        if not isinstance(flags, (list, tuple)) or len(flags) != len(members):
            retry = smismember(_ONLINE_USERS_KEY, *members)
            if isinstance(retry, bool):
                retry = [retry]
            flags = retry
        return [bool(flag) for flag in flags]

    @classmethod
    def _candidates_in_online_set(cls, candidates, client) -> List[int]:
        """Return the candidates present in the shared online SET, in order.

        Membership is probed for the caller's candidates only (SMISMEMBER
        in bounded chunks on the production client, SISMEMBER as the
        per-id fallback). The previous implementation SMEMBERS'd the
        whole ``presence:online_users`` set — every online user in the
        deployment — on every friends/@here read, just to intersect it
        with a handful of friend/member ids. The full fetch remains only
        as a last resort for clients exposing no membership probe at all.
        """
        smismember = getattr(client, "smismember", None)
        if callable(smismember):
            present: List[int] = []
            for start in range(0, len(candidates), _ONLINE_LEASE_CHUNK):
                chunk = candidates[start : start + _ONLINE_LEASE_CHUNK]
                flags = cls._smismember_chunk(client, [str(uid) for uid in chunk])
                present.extend(uid for uid, flag in zip(chunk, flags) if flag)
            return present

        sismember = getattr(client, "sismember", None)
        if callable(sismember):
            return [uid for uid in candidates if sismember(_ONLINE_USERS_KEY, str(uid))]

        smembers = getattr(client, "smembers", None)
        if callable(smembers):
            online: set = set()
            for raw in cast(Any, smembers(_ONLINE_USERS_KEY)):
                try:
                    online.add(int(raw))
                except (TypeError, ValueError):
                    continue
            return [uid for uid in candidates if uid in online]

        raise TypeError("valkey client exposes no set-membership probe")

    def _live_online_ids(self, candidate_ids, client) -> set:
        """Resolve candidate ids against the shared online set and leases.

        ``presence:online_users`` is a Valkey SET shared by every worker and
        its whole-key TTL is refreshed by ANY member's heartbeat. A worker
        that dies without publishing OFFLINE leaves its users in the set, and
        sibling workers keep pushing that TTL out, so the ghosts would be
        reported online forever. The persisted ``pres_presence.last_seen``
        plus a live status is the per-member lease: a candidate with no
        backing row or a stale lease is SREM'd on read and excluded.

        Only the caller's candidates are probed in the set (never a full
        SMEMBERS of every online user), and lease inspection is capped at
        MAX_ONLINE_QUERY_ORPHANS_PER_CHECK candidates; candidates past the
        cap are returned untouched rather than scanned, so a single online
        query cannot be forced into unbounded work.
        """
        candidates: List[int] = []
        seen: set = set()
        for raw in candidate_ids or []:
            try:
                uid = int(raw)
            except (TypeError, ValueError):
                continue
            if uid not in seen:
                seen.add(uid)
                candidates.append(uid)
        if not candidates:
            return set()

        present = self._candidates_in_online_set(candidates, client)
        if not present:
            return set()

        limit = min(len(present), MAX_ONLINE_QUERY_ORPHANS_PER_CHECK)
        inspected = present[:limit]
        now = self._get_timestamp()
        cutoff = now - self._presence_timeout_ms
        # A peer stamp far in the future is corrupt, not proof of life: it
        # would satisfy ``last_seen >= cutoff`` until the clock catches up,
        # pinning a dead worker's member past every prune.
        ceiling = now + PRESENCE_MAX_CLOCK_SKEW_MS
        live: set = set()
        try:
            for start in range(0, len(inspected), _ONLINE_LEASE_CHUNK):
                chunk = inspected[start : start + _ONLINE_LEASE_CHUNK]
                placeholders = ",".join("?" * len(chunk))
                rows = self._db.fetch_all(
                    f"""SELECT user_id FROM pres_presence
                        WHERE user_id IN ({placeholders})
                        AND status IN ('online', 'idle', 'dnd')
                        AND last_seen >= ? AND last_seen <= ?""",
                    tuple(chunk) + (cutoff, ceiling),
                )
                live.update(int(row["user_id"]) for row in rows)
        except Exception as e:
            # An unreadable lease is not proof of life: fail closed so a
            # crashed worker's member is not served as online.
            logger.debug(f"Online member lease check failed: {e}")
            live = set()

        stale = [uid for uid in inspected if uid not in live]
        if stale:
            try:
                client.srem(_ONLINE_USERS_KEY, *[str(uid) for uid in stale])
            except Exception as e:
                logger.debug(f"Online ghost prune failed: {e}")
        live.update(present[limit:])
        return live

    def get_online_friends(self, user_id: int) -> List[int]:
        """
        Get list of online friend user IDs.

        Args:
            user_id: ID of the user

        Returns:
            List of online friend user IDs
        """
        if not self._relationships:
            return []

        friend_ids = self._relationships.get_friend_ids(user_id)
        if not friend_ids:
            return []

        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    online_set = self._live_online_ids(friend_ids, client)
                    return [fid for fid in friend_ids if fid in online_set]
                except Exception as e:
                    logger.debug(f"Valkey get_online_friends failed: {e}")

        online_statuses = [
            UserStatus.ONLINE.value,
            UserStatus.IDLE.value,
            UserStatus.DND.value,
        ]

        status_placeholders = ",".join("?" * len(online_statuses))
        online_ids: List[int] = []
        for chunk in _iter_online_id_chunks(list(friend_ids)):
            placeholders = ",".join("?" * len(chunk))
            rows = self._db.fetch_all(
                f"""SELECT user_id FROM pres_presence
                    WHERE user_id IN ({placeholders})
                    AND status IN ({status_placeholders})""",
                tuple(chunk) + tuple(online_statuses),
            )
            online_ids.extend(row["user_id"] for row in rows)
        return online_ids

    def get_online_server_members(self, user_id: int, server_id: int) -> List[int]:
        """
        Get list of online member user IDs in a server.

        Args:
            user_id: ID of the user making the request
            server_id: ID of the server

        Returns:
            List of online member user IDs

        NOTE: only members of the server may query its online members.
        ``user_id == 0`` is the reserved system caller (e.g. @here mention
        fan-out in the notifications module) and bypasses the membership
        check; any other non-member gets an empty list instead of leaking
        the server's online roster.
        """
        if not self._servers:
            return []

        if user_id != 0:
            is_member = getattr(self._servers, "_is_member", None)
            if callable(is_member):
                if not is_member(server_id, user_id):
                    return []
            else:
                try:
                    members = self._servers.get_members(user_id, server_id)
                    if not members:
                        return []
                except Exception:
                    return []

        if hasattr(self._servers, "get_member_user_ids"):
            member_ids = self._servers.get_member_user_ids(server_id)
        else:
            members = self._servers.get_members(user_id, server_id)
            if not members:
                return []
            member_ids = [m.user_id for m in members]

        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    online_set = self._live_online_ids(member_ids, client)
                    return [mid for mid in member_ids if mid in online_set]
                except Exception as e:
                    logger.debug(f"Valkey get_online_server_members failed: {e}")

        online_statuses = [
            UserStatus.ONLINE.value,
            UserStatus.IDLE.value,
            UserStatus.DND.value,
        ]

        status_placeholders = ",".join("?" * len(online_statuses))
        online_ids: List[int] = []
        for chunk in _iter_online_id_chunks(list(member_ids)):
            placeholders = ",".join("?" * len(chunk))
            rows = self._db.fetch_all(
                f"""SELECT user_id FROM pres_presence
                    WHERE user_id IN ({placeholders})
                    AND status IN ({status_placeholders})""",
                tuple(chunk) + tuple(online_statuses),
            )
            online_ids.extend(row["user_id"] for row in rows)
        return online_ids
