from typing import Any, Dict, Optional, List

from src.core.base import SnowflakeID
from src.core.security.hardening import HardeningViolation
from src.core.security.hardening.text import reject_control_characters
from ..exceptions import (
    InvalidServerNameError,
    InvalidChannelNameError,
    InvalidRoleNameError,
)
from .protocol import ServerProtocol


# Sentinel for ``_get_member_role_rows``: "caller did not supply a member row".
# A supplied ``None`` is an authoritative "no membership row", not a miss.
_MEMBER_ROWS_UNSET = object()


class CacheOpsMixin(ServerProtocol):
    """Mixin for cache and validation operations."""

    _cache_ttl: int = 60
    _member_cache_prefix: str = "srv_member:"
    _permission_cache_prefix: str = "srv_permission:"
    _channel_cache_prefix: str = "srv_channel:"
    _server_owner_cache_prefix: str = "srv_owner:"
    _member_roles_cache_prefix: str = "srv_member_roles:"
    _roster_cache_prefix: str = "srv_roster"

    def _invalidate_roster_caches(
        self, server_id: Optional[SnowflakeID] = None
    ) -> None:
        """Drop cached per-viewer roster pages.

        A roster page embeds each member's nickname, role ids and timeout
        state, so every membership or member-field mutation must evict it for
        all viewers immediately rather than leaving stale data for the short
        ``srv_roster`` TTL.  Pass ``server_id`` to narrow the clear to one
        server; omit it to drop the whole namespace.
        """
        from src.core.database import invalidate_pattern

        if server_id is None:
            invalidate_pattern(f"{self._roster_cache_prefix}:*")
        else:
            invalidate_pattern(f"{self._roster_cache_prefix}:*:{int(server_id)}:*")

    def _permission_cache_key(self, prefix: str, key: Any) -> Any:
        """Map a permission key to the canonical form readers look up.

        ``RoleHandler.get_permissions_batch`` warms the permission cache with a
        ``(user_id, server_id, channel_id)`` tuple, while the single-channel
        ``get_permissions`` reader looks up the string key
        ``perms:{user}:{server}:{channel}``.  Composing them verbatim made the
        batch warm entries unreachable: the next channel-scoped permission
        check re-resolved owner, roles and overrides from the database, and the
        warmed entries also escaped the ``srv_permission:perms:{user}:{server}:*``
        invalidation pattern.  Normalize the tuple to the canonical key so a
        batched resolve is reusable by the per-channel checks that follow it
        and is covered by the existing invalidation.  Other cache tiers and
        key shapes are composed exactly as before.
        """
        if (
            prefix == self._permission_cache_prefix
            and isinstance(key, tuple)
            and len(key) == 3
        ):
            return f"perms:{int(key[0])}:{int(key[1])}:{int(key[2])}"
        return key

    def _cache_get(self, prefix: str, key: Any, default: Any = None) -> Any:
        cache_key = f"{prefix}{self._permission_cache_key(prefix, key)}"
        from src.core.database import cache_get

        value = cache_get(cache_key)
        return value if value is not None else default

    def _cache_set(self, prefix: str, key: Any, value: Any) -> None:
        cache_key = f"{prefix}{self._permission_cache_key(prefix, key)}"
        from src.core.database import cache_set

        cache_set(cache_key, value, ttl=self._cache_ttl)

    def _cache_invalidate(self, prefix: str, key: Optional[Any] = None) -> None:
        from src.core.database import invalidate_pattern, cache_delete

        if key is None:
            invalidate_pattern(f"{prefix}*")
        else:
            cache_key = f"{prefix}{self._permission_cache_key(prefix, key)}"
            cache_delete(cache_key)

    def _invalidate_permission_caches(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> None:
        """Drop every permission result cached for *user_id* in *server_id*.

        Permission decisions are cached in three independent tiers, so all
        three must be cleared or a role/override/ownership change keeps serving
        stale RBAC results for up to the cache TTL:

        * ``perms:{user}:{server}:{channel}`` — the bare Valkey tier written by
          ``RoleHandler.get_permissions``.
        * ``srv_permission:perms:{user}:{server}:{channel}`` — the prefixed
          (memory + Valkey) tier written through ``_cache_set``.
        * ``has_perm:*`` — the ``@cached`` tier behind ``has_permission``.
        """
        from src.core.database import invalidate_pattern

        from ..channel_access_cache import get_channel_access_cache

        server_id = int(server_id)
        user_id = int(user_id)
        invalidate_pattern(f"perms:{user_id}:{server_id}:*")
        invalidate_pattern(f"srv_permission:perms:{user_id}:{server_id}:*")
        invalidate_pattern("has_perm:*")
        # Bump the bounded L1 epoch so no cached channel-view decision from the
        # old permission snapshot can be replayed after this change.
        get_channel_access_cache().bump(server_id, user_id)
        from .member_role_rows_cache import invalidate_member_role_rows_cache

        invalidate_member_role_rows_cache()

    def _invalidate_server_permission_caches(self, server_id: SnowflakeID) -> None:
        """Drop every permission result cached for *server_id*.

        Role permission changes and role deletion affect every member who held
        the role, so the caches cannot be keyed to a single user. Clears both
        the bare ``perms:`` tier and the prefixed ``srv_permission:`` tier for
        the whole server, plus the ``has_perm`` decorator tier. It also drops
        the cached ``Member`` role-id snapshots (``member_data:*``) and the
        member-list/roster tiers, which otherwise keep serving a removed role
        to HTTP readers and gateway member chunks until their TTL expires.
        """
        from src.core.database import invalidate_pattern

        from ..channel_access_cache import get_channel_access_cache

        server_id = int(server_id)
        invalidate_pattern(f"perms:*:{server_id}:*")
        invalidate_pattern(f"srv_permission:perms:*:{server_id}:*")
        invalidate_pattern("has_perm:*")
        # A role-wide change also changes every holder's cached *Member*
        # snapshot. ``MemberHandler.get_member`` memoises the member's role ids
        # under ``member_data:*`` for 30s, and the roster tiers embed the same
        # ids; deleting/editing/moving a role therefore kept the removed role
        # in those payloads (including the gateway GUILD_MEMBERS_CHUNK roles)
        # until TTL expiry -- a stale permission snapshot carried by live
        # connections. Evict the member namespace and both roster tiers here,
        # at the mutation boundary, alongside the RBAC epoch bump. These are
        # conservative full-namespace clears: role mutations are rare, and a
        # miss always recomputes from the authoritative tables (fail closed).
        invalidate_pattern("member_data:*")
        invalidate_pattern("server_members_api:*")
        self._invalidate_roster_caches(server_id)
        # A role-wide change invalidates every member's channel-view decision
        # in the server; advancing the server epoch retires them all at once.
        get_channel_access_cache().bump(server_id)
        from .member_role_rows_cache import invalidate_member_role_rows_cache

        invalidate_member_role_rows_cache()

    def _invalidate_owner_cache(self, server_id: SnowflakeID) -> None:
        """Drop cached ownership so an ownership transfer takes effect now.

        Ownership is read from two key names (``srv_owner:`` via the prefixed
        tier and ``server_owner:`` via a bare Valkey key), so both are cleared.
        Without this, the previous owner keeps ``is_owner=True`` in
        ``get_permissions`` and therefore retains full administrator access for
        up to the owner-cache TTL after the transfer.
        """
        from src.core.database import cache_delete

        from ..channel_access_cache import get_channel_access_cache

        server_id = int(server_id)
        cache_delete(f"srv_owner:{server_id}")
        cache_delete(f"server_owner:{server_id}")
        # Ownership changes alter administrator/role decisions for the whole
        # server; retire every cached channel-view verdict for that scope.
        get_channel_access_cache().bump(server_id)
        from .member_role_rows_cache import invalidate_member_role_rows_cache

        invalidate_member_role_rows_cache()

    def _invalidate_member_caches(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> None:
        """Drop every cache entry that depends on *user_id*'s membership.

        ``is_member`` stores under two key names (``is_member:...`` and the
        prefixed ``srv_member:is_member:...`` tier), and ``get_member`` /
        ``get_servers`` keep their own caches. Membership changes (join, kick,
        ban, leave) must clear all of them so a removed user is not still
        treated as a member — or a new member denied — for the cache TTL.
        """
        from src.core.database import cache_delete, invalidate_pattern
        from .member_count_cache import invalidate_member_count_cache

        server_id = int(server_id)
        user_id = int(user_id)
        # Server deletion revokes every member in one request and calls this
        # funnel once per member. The server-wide/global tiers cleared below
        # (member count, roster pages, server member/channel list namespaces,
        # ``has_perm:*`` verdicts and member-role rows) do not depend on the
        # member id: repeating them N times in one request is identical work.
        # Bulk callers set ``_bulk_member_revocation`` around their loop and
        # clear each shared tier exactly once afterwards; identity-scoped keys
        # are still evicted here for every member so the sweep stays fail
        # closed.
        bulk = getattr(self, "_bulk_member_revocation", False)

        if not bulk:
            invalidate_member_count_cache()
        cache_delete(f"is_member:{server_id}:{user_id}")
        cache_delete(f"srv_member:is_member:{server_id}:{user_id}")
        invalidate_pattern(f"member_data:*{user_id}*")
        if not bulk:
            invalidate_pattern("server_members_api:*")
        cache_delete(f"user_servers:{user_id}")
        # The bound ``get_servers`` tier (``@cached(ttl=15,
        # prefix="user_servers")``) never writes the plain ``user_servers:<uid>``
        # key deleted above: it keys entries as ``user_servers:int:<uid>``
        # (default limit) or ``user_servers:int:<uid>:...`` (explicit limit).
        # That list is derived entirely from ``srv_members``, so a kick/ban/
        # leave/reap that only reaches this core funnel left the removed
        # member reading a still-warm server list (including the server they
        # just lost) for the full 15s TTL. Drop the real decorator keys too;
        # the exact and scoped-wildcard forms cover both call shapes without
        # evicting another user's entry.
        cache_delete(f"user_servers:int:{user_id}")
        invalidate_pattern(f"user_servers:int:{user_id}:*")
        # The HTTP GET /servers tier (``@cached(prefix="user_servers_api")``
        # with ``authenticated_cache_key``) keys entries as
        # ``user_servers_api:current_user:TokenInfo:<uid>``. It is a per-viewer
        # projection of ``srv_members``, so a kick/ban/leave/reap that only
        # reaches this core funnel left the removed member replaying a warm
        # 200 server list -- still containing the server they lost -- for the
        # whole API TTL. The HTTP kick helper clears the whole namespace, but
        # core-only callers (automod, admin, bot, reaping) never reach it, so
        # drop this viewer's entry here. Anchor the glob on the numeric uid so
        # one member's eviction cannot wipe another viewer's list.
        invalidate_pattern(f"user_servers_api:*:TokenInfo:{user_id}")
        # The search layer memoizes each target user's *set of server ids*
        # under a separate key (SearchAccessMixin._get_user_servers_map) so it
        # can compute mutual-server counts without one query per hit. That
        # memo is authorization-adjacent: after a kick/ban/leave it must not
        # keep claiming the removed member still shares a server for the
        # whole cache TTL. No other membership mutation helper clears it, so
        # drop it here alongside the authoritative ``user_servers`` entry.
        cache_delete(f"user:servers:{user_id}")
        if not bulk:
            # The core per-viewer roster read (srv_roster:*) is a separate
            # tier from the HTTP one above; a membership change alters it for
            # every viewer, so drop it here too.
            self._invalidate_roster_caches(server_id)
            # Both channel-list tiers embed the membership gate in their
            # cached body and the ``has_perm``/member-role-row tiers are
            # global; all are cleared once by the bulk caller's server-wide
            # sweep instead of once per member.
            invalidate_pattern("server_channels:*")
            invalidate_pattern("server_channels_api:*")
            self._invalidate_permission_caches(server_id, user_id)

    def _validate_server_name(self, name: str) -> str:
        if not name or not name.strip():
            raise InvalidServerNameError("Server name cannot be empty")

        try:
            name = reject_control_characters(name, "Server name")
        except HardeningViolation as exc:
            raise InvalidServerNameError(str(exc), name) from exc

        name = name.strip()
        min_len = self._config.get("server_name_min_length", 2)
        max_len = self._config.get("server_name_max_length", 100)

        if len(name) < min_len:
            raise InvalidServerNameError(
                f"Server name must be at least {min_len} characters", name
            )
        if len(name) > max_len:
            raise InvalidServerNameError(
                f"Server name cannot exceed {max_len} characters", name
            )
        return name

    def _validate_channel_name(self, name: str) -> str:
        if not name or not name.strip():
            raise InvalidChannelNameError("Channel name cannot be empty")

        name = name.strip()

        if not name.isascii():
            raise InvalidChannelNameError("Channel name must be ASCII", name)

        if not any(ch.isalnum() for ch in name):
            raise InvalidChannelNameError(
                "Channel name must contain letters or digits", name
            )

        name = name.replace(" ", "-")

        min_len = self._config.get("channel_name_min_length", 1)
        max_len = self._config.get("channel_name_max_length", 100)

        if len(name) < min_len:
            raise InvalidChannelNameError(
                f"Channel name must be at least {min_len} characters", name
            )
        if len(name) > max_len:
            raise InvalidChannelNameError(
                f"Channel name cannot exceed {max_len} characters", name
            )
        return name

    def _validate_role_name(self, name: str) -> str:
        if not name or not name.strip():
            raise InvalidRoleNameError("Role name cannot be empty")

        name = name.strip()
        min_len = self._config.get("role_name_min_length", 1)
        max_len = self._config.get("role_name_max_length", 100)

        if len(name) < min_len:
            raise InvalidRoleNameError(
                f"Role name must be at least {min_len} characters", name
            )
        if len(name) > max_len:
            raise InvalidRoleNameError(
                f"Role name cannot exceed {max_len} characters", name
            )
        return name

    def _get_member_role_rows(
        self,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
        member: Any = _MEMBER_ROWS_UNSET,
    ) -> List[Dict[str, Any]]:
        """Resolve a member's roles, memoized by identity and RBAC epoch.

        This is consulted repeatedly while resolving permissions and hierarchy
        for one request. The bounded, epoch-keyed L0 collapses those repeated
        joins; a miss or any cache error recomputes from the authoritative
        tables. The key includes server, user and the shared RBAC epoch, so no
        member's roles can be served for another and a revoked role becomes
        unreachable the moment its mutation bumps the epoch.

        ``member`` is the optional authoritative member row already loaded by
        the caller (see ``RolePermissionMixin.get_permissions``). On an L0 miss
        it is reused instead of issuing another ``get_member`` for the same
        pair; a caller that supplies it must have loaded it from this manager
        for exactly these ids. ``None`` is a valid authoritative answer ("no
        membership row") and is honoured as such, so the sentinel -- not
        ``None`` -- distinguishes "not supplied" from "proved absent". Without
        it the resolver fetches the row itself, preserving the old behaviour
        for every other caller and the fail-closed empty-roles verdict.
        """
        from .member_role_rows_cache import (
            _MISS as _ROLE_ROWS_MISS,
            get_cached_member_role_rows,
            member_role_rows_version,
            prime_member_role_rows,
        )

        sid, uid = int(server_id), int(user_id)
        # Capture the decision identity BEFORE the slow, DB-backed resolver
        # runs. ``prime_member_role_rows`` files under this exact version: if a
        # role change / kick commits mid-resolution, its epoch bump retires the
        # captured key so a PRE-revocation role set cannot be replayed under
        # the NEW epoch for the rest of the TTL. Re-deriving the version at
        # prime time would file the stale rows in the freshly invalidated
        # namespace.
        try:
            version = member_role_rows_version(sid, uid)
        except Exception:
            version = None  # cache unusable: skip filing, never guess a version
        cached = get_cached_member_role_rows(sid, uid, version)
        if cached is not _ROLE_ROWS_MISS:
            return cached

        if member is _MEMBER_ROWS_UNSET:
            member = self.get_member(server_id, user_id)
        if not member:
            rows: List[Dict[str, Any]] = []
        else:
            db_rows = self._db.fetch_all(
                """SELECT r.* FROM srv_roles r
                   INNER JOIN srv_member_roles mr ON r.id = mr.role_id
                   WHERE mr.member_id = ? AND r.deleted = 0""",
                (member.id,),
            )
            rows = [dict(row) for row in db_rows]

        # Freeze once and return the same immutable snapshot a cache hit
        # returns; role rows carry the permission vocabulary behind every
        # hierarchy decision, so no caller may hold a mutable handle to them.
        return prime_member_role_rows(sid, uid, rows, version)
