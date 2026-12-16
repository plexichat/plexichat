from typing import Optional, List, Set

from src.core.base import SnowflakeID
from src.core.database.cache import cached

from ..models import Member, AuditLogAction
from ..exceptions import (
    ServerNotFoundError,
    OwnerCannotLeaveError,
    MemberNotFoundError,
    ServerAccessDeniedError,
)
from .protocol import ServerProtocol

# The per-viewer roster page is one of the hottest member reads: presence,
# gateway fan-out, websocket handlers and REST all page the same server roster
# many times in a single request.  Memoise that page briefly, with a key that
# is explicitly partitioned by the requesting credential.
#
# Three invariants shape this cache (pinned by
# tests/servers/test_core_roster_read_cache.py):
#  * the membership gate runs on EVERY call, OUTSIDE and BEFORE the cached
#    loader.  A warm (even poisoned) page can never turn a would-be denial
#    into a 200 for a user who is not a member.
#  * the key carries ``user_id`` as its own bounded segment, so one viewer's
#    page is never replayed to another credential.
#  * every roster-changing mutation drops this namespace immediately through
#    ``CacheOpsMixin._invalidate_roster_caches`` instead of waiting out the
#    short TTL.
_ROSTER_CACHE_PREFIX = "srv_roster"
_ROSTER_CACHE_TTL = 20

# Bound the ``user_id IN (...)`` fan-out of a bulk membership resolution so
# every statement stays under the backend bind-variable cap (matching the
# channel-view bulk resolver's chunk bound).
_SERVER_MEMBER_BULK_CHUNK_SIZE = 500


def _roster_cache_key(
    _self: "MemberOpsMixin",
    user_id: SnowflakeID,
    server_id: SnowflakeID,
    limit: int = 100,
    after_id: Optional[SnowflakeID] = None,
) -> str:
    """Build a bounded, credential-partitioned key for a roster page.

    The ``@cached`` decorator passes the bound instance first to custom
    builders; ``self`` is intentionally ignored so entries are shared across
    manager instances (the credential lives in ``user_id``, not the object).
    """
    return (
        f"{_ROSTER_CACHE_PREFIX}:{int(user_id)}:{int(server_id)}:"
        f"{int(limit)}:{int(after_id) if after_id else 0}"
    )


class MemberOpsMixin(ServerProtocol):
    """Mixin for member operations."""

    def _is_member(self, server_id: SnowflakeID, user_id: SnowflakeID) -> bool:
        from .member_presence_cache import (
            _MISS as _PRESENCE_MISS,
            get_cached_is_member,
            prime_is_member,
        )

        cached = get_cached_is_member(self._db, server_id, user_id)
        if cached is not _PRESENCE_MISS:
            return cached

        row = self._db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server_id, user_id),
        )
        verdict = row is not None
        prime_is_member(self._db, server_id, user_id, verdict)
        return verdict

    def get_server_member_user_ids(
        self, user_ids: List[SnowflakeID], server_id: SnowflakeID
    ) -> Set[int]:
        """Fresh bulk membership verdict for many users in one server.

        Answers, for a whole candidate set at once, the membership half of
        ``get_server(server_id, user_id)`` (``_is_member``): the genuine
        integer user ids among ``user_ids`` that hold a ``srv_members``
        row for this server. A missing or soft-deleted server yields an
        empty set, matching ``get_server`` returning ``None`` for every
        viewer of a deleted guild. Only the candidate ids passed in can
        appear in the result.

        Deliberately uncached: unlike the roster L0 behind
        ``get_member_user_ids``, these rows are read live on every call so
        a fan-out gate that re-checks CURRENT membership can never grant
        on a TTL-stale roster after a kick/leave. Only a genuine ``int``
        row value is accepted -- a coercible-but-malformed stored id
        ("05", 5.9, True) never matches ``_is_member``'s bound-parameter
        equality and must not be laundered into a grant here either.
        """
        result: Set[int] = set()
        if type(server_id) is not int:
            return result
        ids: List[int] = []
        seen = set()
        for uid in user_ids or ():
            if type(uid) is int and uid not in seen:
                seen.add(uid)
                ids.append(uid)
        if not ids:
            return result
        server_row = self._db.fetch_one(
            "SELECT 1 FROM srv_servers WHERE id = ? AND deleted = 0",
            (server_id,),
        )
        if not server_row:
            return result
        for start in range(0, len(ids), _SERVER_MEMBER_BULK_CHUNK_SIZE):
            chunk = ids[start : start + _SERVER_MEMBER_BULK_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            rows = (
                self._db.fetch_all(
                    "SELECT user_id FROM srv_members "
                    f"WHERE server_id = ? AND user_id IN ({placeholders})",
                    (server_id, *chunk),
                )
                or []
            )
            for row in rows:
                try:
                    uid = row["user_id"]
                except (KeyError, TypeError, IndexError):
                    continue
                if type(uid) is int:
                    result.add(uid)
        return result

    def get_members(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        limit: int = 100,
        after_id: Optional[SnowflakeID] = None,
    ) -> List[Member]:
        """Return a page of the server roster to an authorized member.

        The membership check is deliberately OUTSIDE the cached loader: it is
        an authorization boundary and must run on every call before any cache
        tier is consulted.  A cached page therefore cannot keep granting roster
        access to a user who has since left or been removed from the server.
        """
        if not self._is_member(server_id, user_id):
            raise ServerAccessDeniedError("Not a member of this server")
        return self._get_members_cached(user_id, server_id, limit, after_id)

    @cached(
        ttl=_ROSTER_CACHE_TTL,
        prefix=_ROSTER_CACHE_PREFIX,
        key_builder=_roster_cache_key,
        single_flight=True,
    )
    def _get_members_cached(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        limit: int,
        after_id: Optional[SnowflakeID],
    ) -> List[Member]:
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump the whole list.
        limit = max(0, min(limit, 999))

        query = "SELECT * FROM srv_members WHERE server_id = ?"
        params: List[SnowflakeID | int] = [server_id]

        if after_id:
            query += " AND id > ?"
            params.append(after_id)

        query += " ORDER BY id LIMIT ?"
        params.append(limit)

        rows = self._db.fetch_all(query, tuple(params))
        if not rows:
            return []

        member_ids = [row["id"] for row in rows]
        if not member_ids:
            return []

        placeholders = ",".join(["?"] * len(member_ids))
        role_rows = self._db.fetch_all(
            f"SELECT member_id, role_id FROM srv_member_roles WHERE member_id IN ({placeholders})",
            tuple(member_ids),
        )

        roles_map = {}
        for rr in role_rows:
            mid = rr["member_id"]
            if mid not in roles_map:
                roles_map[mid] = []
            roles_map[mid].append(rr["role_id"])

        from .converters import _row_to_member

        return [_row_to_member(row, roles=roles_map.get(row["id"], [])) for row in rows]

    def get_member_user_ids(
        self,
        server_id: SnowflakeID,
        exclude_user_id: Optional[SnowflakeID] = None,
    ) -> List[SnowflakeID]:
        """Return the server's member user ids, memoized for the fan-out burst.

        Gateway routing, presence/typing, voice and REST call this for the same
        server many times per event.  A bounded, short-TTL L0 collapses the
        repeated reads; the key carries both the server and the exclude filter
        so one audience can never be served for another.  A miss (or any cache
        error) recomputes from the authoritative ``srv_members`` table, so the
        cache can never synthesize or widen a recipient set.  Every membership
        mutation drops the namespace through the shared funnel.
        """
        from .member_id_cache import (
            _MISS as _MEMBER_IDS_MISS,
            get_cached_member_user_ids,
            prime_member_user_ids,
        )

        cached = get_cached_member_user_ids(server_id, exclude_user_id)
        if cached is not _MEMBER_IDS_MISS:
            return cached

        query = "SELECT user_id FROM srv_members WHERE server_id = ?"
        params: List[SnowflakeID] = [server_id]

        if exclude_user_id:
            query += " AND user_id != ?"
            params.append(exclude_user_id)

        rows = self._db.fetch_all(query, tuple(params))
        result = [row["user_id"] for row in rows]
        prime_member_user_ids(server_id, exclude_user_id, result)
        return result

    def get_all_shared_member_ids(self, user_id: SnowflakeID) -> List[SnowflakeID]:
        """Return every user sharing a server with ``user_id``, memoized.

        Presence broadcasts, the presence-read gate, disconnect typing cleanup
        and profile visibility all ask for this same audience for the same
        subject in a burst.  The answer only changes on a membership write, so
        a bounded short-TTL L0 collapses the repeated self-join.  The key is the
        subject alone (the query has no other input), so one user's audience can
        never be served for another; a miss/error recomputes from the
        authoritative ``srv_members`` table and never widens the set.
        """
        from .shared_member_cache import (
            _MISS as _SHARED_MEMBERS_MISS,
            get_cached_shared_member_ids,
            prime_shared_member_ids,
        )

        cached = get_cached_shared_member_ids(user_id)
        if cached is not _SHARED_MEMBERS_MISS:
            return cached

        rows = self._db.fetch_all(
            """SELECT DISTINCT m2.user_id
               FROM srv_members m1
               JOIN srv_members m2 ON m1.server_id = m2.server_id
               WHERE m1.user_id = ? AND m2.user_id != ?""",
            (user_id, user_id),
        )
        result = [row["user_id"] for row in rows]
        prime_shared_member_ids(user_id, result)
        return result

    def is_timed_out(self, user_id: SnowflakeID, server_id: SnowflakeID) -> bool:
        member = self.get_member(server_id, user_id)
        if not member or not member.timeout_until:
            return False

        return member.timeout_until > self._get_timestamp()

    def remove_member(self, user_id: SnowflakeID, server_id: SnowflakeID) -> bool:
        server = self.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        if server.owner_id == user_id:
            raise OwnerCannotLeaveError(
                "Owner cannot leave. Transfer ownership first or delete the server."
            )

        member = self.get_member(server_id, user_id)
        if not member:
            raise MemberNotFoundError("Not a member of this server")

        # SECURITY: the role-grant deletion and the membership deletion used
        # to be separate autocommit writes (SQLite runs with isolation_level=None).
        # A failure after the role grants were deleted left the member in the
        # server with none of their grants -- a half-applied leave. Hold both
        # deletions in ONE transaction so a failed write rolls both back. DB
        # doubles without transaction control keep the legacy autocommit path.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            self._db.execute(
                "DELETE FROM srv_member_roles WHERE member_id = ?",
                (member.id,),
            )
            self._db.execute(
                "DELETE FROM srv_members WHERE server_id = ? AND user_id = ?",
                (server_id, user_id),
            )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise

        if self._messaging:
            try:
                channels = self._db.fetch_all(
                    "SELECT conversation_id FROM srv_channels WHERE server_id = ? AND deleted = 0",
                    (server_id,),
                )
                conv_ids = [
                    ch["conversation_id"] for ch in channels if ch["conversation_id"]
                ]

                if conv_ids:
                    if hasattr(
                        self._messaging, "remove_participant_from_conversations"
                    ):
                        self._messaging.remove_participant_from_conversations(
                            user_id, conv_ids
                        )
            except Exception as e:
                import utils.logger as logger

                logger.error(
                    f"Error removing member {user_id} from server conversations: {e}"
                )

        self._cache_invalidate(
            self._member_roles_cache_prefix, f"{server_id}:{user_id}"
        )
        self._invalidate_member_caches(server_id, user_id)

        self._log_audit(
            server_id, user_id, AuditLogAction.MEMBER_LEAVE, "member", user_id
        )

        return True
