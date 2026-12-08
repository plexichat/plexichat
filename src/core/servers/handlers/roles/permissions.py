"""Effective permission resolution, caching and permission checks."""

import json
from typing import Any, Dict, List, Optional, Tuple

from src.core.base import SnowflakeID
from src.core.database import cached

from ...channel_access_cache import get_channel_access_cache
from ...permission_utils import (
    calculate_base_permissions,
    apply_channel_overrides,
    has_permission as check_permission,
)
from .protocol import RoleHandlerProtocol

# --- Bounded decode of the cross-worker permission cache -------------------
# ``perms:{user}:{server}:{channel}`` is written into the shared Valkey cache
# by whichever worker resolved it (``cache_set`` at the end of
# ``get_permissions``) and read back by every sibling worker.  A stale, corrupt
# or peer-poisoned value on that shared channel therefore reaches this worker
# WITHOUT passing through the validated cross-worker event decoder.  The old
# reader fed the raw string straight to ``json.loads`` and installed the result
# as an authoritative permission map in the in-memory cache.  Decode under
# hard byte/shape bounds instead and recompute from the database on any
# violation (fail closed).
MAX_CACHED_PERMISSION_BYTES = 32 * 1024
MAX_CACHED_PERMISSION_KEYS = 256
MAX_CACHED_PERMISSION_KEY_CHARS = 128


def decode_cached_permissions(raw: Any) -> Optional[Dict[str, bool]]:
    """Return a bounded ``{permission: bool}`` map, or ``None`` on any violation.

    Accepts raw JSON text from Valkey (the common case), bytes, or an
    already-decoded mapping.  Never mutates ``raw``; the returned dict is a
    fresh copy whose values are genuine booleans, so a truthy string/int can
    never be interpreted as a grant.  Every malformed or oversized input is
    refused so the caller recomputes from authoritative rows.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except UnicodeEncodeError:
            return None
        # Pre-parse byte ceiling: refuse an oversized buffer before json.loads
        # can allocate for it; never let a peer pin unbounded parse work.
        if len(encoded) > MAX_CACHED_PERMISSION_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return None
    elif isinstance(raw, dict):
        value = raw
    else:
        return None
    if not isinstance(value, dict) or len(value) > MAX_CACHED_PERMISSION_KEYS:
        return None
    result: Dict[str, bool] = {}
    for key, allowed in value.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > MAX_CACHED_PERMISSION_KEY_CHARS
            or not isinstance(allowed, bool)
        ):
            return None
        result[key] = allowed
    return result


def _read_shared_permissions(cache_key: str) -> Optional[Dict[str, bool]]:
    """Read the shared permission snapshot through the bounded decoder.

    A raw GET applies the byte ceiling *before* any JSON parse or reflective
    object reconstruction (``cache_get`` runs ``reconstruct_object`` over the
    whole payload).  On a Valkey miss, fall back to the in-memory tier through
    ``cache_get`` so a copy written by a worker whose Valkey write failed is
    still honoured -- it is decoded under the same bounds.
    """
    from src.core.database import cache_get, get_valkey_client, valkey_available

    if valkey_available():
        client = get_valkey_client()
        if client is not None and hasattr(client, "get"):
            try:
                raw = client.get(cache_key)
            except Exception:
                raw = None
            if raw is not None:
                return decode_cached_permissions(raw)
    return decode_cached_permissions(cache_get(cache_key))


# --- Bounded decode of the PREFIXED shared permission cache ---------------
# ``srv_permission:perms:*`` is a second, independent peer-writable copy of the
# SAME permission map held in the bare ``perms:*`` tier bounded above. It is
# written by ``_cache_set`` on every worker and read back by the generic
# ``cache_get`` (``get_json`` -> unbounded ``json.loads`` + ``reconstruct_object``).
# ``get_permissions`` used to trust that read verbatim as an authoritative
# permission map, so a stale or peer-poisoned value reached an authz decision
# with no byte/shape bound. Decode this tier under hard byte/depth/node/key/
# string/sequence ceilings and fail closed (``None`` -> recompute from rows).
MAX_PREFIXED_PERMISSION_BYTES = 32 * 1024
MAX_PREFIXED_PERMISSION_DEPTH = 8
MAX_PREFIXED_PERMISSION_NODES = 1024
MAX_PREFIXED_PERMISSION_KEYS = 256
MAX_PREFIXED_PERMISSION_KEY_CHARS = 128
MAX_PREFIXED_PERMISSION_STRING_CHARS = 4096
MAX_PREFIXED_PERMISSION_ITEMS = 256


def decode_prefixed_permissions(raw: Any) -> Optional[Dict[str, bool]]:
    """Return a bounded prefixed-cache permission map, or ``None`` on violation.

    The raw byte ceiling is applied BEFORE ``json.loads`` can allocate for the
    text; the decoded tree is walked with bounded depth/nodes/key and string
    widths so a small but hostile shape cannot pin hydration either. Only a
    flat mapping of short string keys to genuine booleans is accepted -- a
    truthy string/int can never be laundered into a grant. Never returns the
    caller's object: the top-level mapping is a fresh copy.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except (UnicodeEncodeError, TypeError):
            return None
        if len(encoded) > MAX_PREFIXED_PERMISSION_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return None
    elif isinstance(raw, dict):
        value = raw
    else:
        return None
    if not isinstance(value, dict) or len(value) > MAX_PREFIXED_PERMISSION_KEYS:
        return None
    nodes = 0
    stack: List[Tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if (
            nodes > MAX_PREFIXED_PERMISSION_NODES
            or depth > MAX_PREFIXED_PERMISSION_DEPTH
        ):
            return None
        if isinstance(item, dict):
            if len(item) > MAX_PREFIXED_PERMISSION_KEYS:
                return None
            for key, child in item.items():
                if (
                    not isinstance(key, str)
                    or len(key) > MAX_PREFIXED_PERMISSION_KEY_CHARS
                ):
                    return None
                if (
                    isinstance(child, (str, bytes, bytearray))
                    and len(child) > MAX_PREFIXED_PERMISSION_STRING_CHARS
                ):
                    return None
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            if len(item) > MAX_PREFIXED_PERMISSION_ITEMS:
                return None
            for child in item:
                if (
                    isinstance(child, (str, bytes, bytearray))
                    and len(child) > MAX_PREFIXED_PERMISSION_STRING_CHARS
                ):
                    return None
                stack.append((child, depth + 1))
        elif isinstance(item, (str, bytes, bytearray)):
            if len(item) > MAX_PREFIXED_PERMISSION_STRING_CHARS:
                return None
    result: Dict[str, bool] = {}
    for key, allowed in value.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key) > MAX_PREFIXED_PERMISSION_KEY_CHARS
            or not isinstance(allowed, bool)
        ):
            return None
        result[key] = allowed
    return result


def _read_prefixed_shared_permissions(
    shared_key: str,
) -> Optional[Dict[str, bool]]:
    """Read one prefixed permission snapshot through the bounded decoder.

    Prefer the raw GET so the byte ceiling is enforced before any JSON parse;
    fall back to ``cache_get`` for minimal clients and for the process-local
    memory tier, decoding the returned value under the same shape bounds. Any
    error or violation is a miss and makes the caller recompute from rows.
    """
    from src.core.database import cache_get, get_valkey_client, valkey_available

    if valkey_available():
        client = get_valkey_client()
        if client is not None and hasattr(client, "get"):
            try:
                raw = client.get(shared_key)
            except Exception:
                raw = None
            if raw is not None:
                return decode_prefixed_permissions(raw)
    return decode_prefixed_permissions(cache_get(shared_key))


# Bulk override hydration must never bind an unbounded IN list: SQLite caps
# variables per statement (~999) and a giant IN list also gives the planner a
# poor plan. Keep one global bind budget per statement, shared by both IN
# lists and the scalar target_id predicate.
_MAX_BULK_CHUNK = 500
# The member query also binds target_id, leaving one fewer channel slot.
_MEMBER_CHANNEL_CHUNK = _MAX_BULK_CHUNK - 1
# The role query binds both dimensions; split the budget across them so the
# combined statement still stays within _MAX_BULK_CHUNK binds.
_ROLE_CHANNEL_CHUNK = _MAX_BULK_CHUNK // 2
_ROLE_TARGET_CHUNK = _MAX_BULK_CHUNK - _ROLE_CHANNEL_CHUNK


def _iter_chunks(items: List[SnowflakeID], size: int):
    for start in range(0, len(items), size):
        yield items[start : start + size]


#: Interaction permissions a live timeout revokes. Shared by the single-channel
#: resolver and the set-based batch resolver so the two boundaries cannot drift:
#: the batch warms the same shared permission cache that every later check reads.
_TIMEOUT_RESTRICTED_PERMISSIONS = (
    "messages.send",
    "messages.add_reactions",
    "voice.speak",
    "voice.connect",
    "messages.attach_files",
    "messages.embed_links",
    # A timed-out member is suspended from interacting with the server.
    # Minting fresh bearer invitations is an interaction: without this gate a
    # suspended member can keep onboarding new accounts for the whole timeout.
    "invites.create",
)


def _apply_timeout_restrictions(
    permissions: Dict[str, bool], member: Any, clock: Any = None
) -> Dict[str, bool]:
    """Revoke interaction permissions from a timed-out member, in place.

    MUST run AFTER channel overrides are applied. An override ``allow`` can
    flip a permission the timeout had already revoked back to True, so applying
    this before the overrides (as the batch resolver did when it reused the
    server-scoped base map) silently re-granted it. The batch resolver warms the
    shared permission cache with its result, so a wrong verdict there becomes
    the authoritative answer for the single-channel resolver too.

    ``member`` may be a Member model or a cached plain dict. ``clock`` is the
    manager's timestamp callable; when it is unavailable or fails, a pending
    timeout fails closed (treated as active) rather than granting.
    """
    if not member:
        return permissions
    if isinstance(member, dict):
        timeout_until = member.get("timeout_until")
    else:
        timeout_until = getattr(member, "timeout_until", None)
    if not timeout_until:
        return permissions
    try:
        now = clock() if callable(clock) else None
    except Exception:
        now = None
    if now is None:
        active = True
    else:
        try:
            active = timeout_until > now
        except TypeError:
            active = True
    if active:
        for perm in _TIMEOUT_RESTRICTED_PERMISSIONS:
            permissions[perm] = False
    return permissions


class RolePermissionMixin(RoleHandlerProtocol):
    def get_permissions_batch(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        channel_ids: List[SnowflakeID],
    ) -> Dict[SnowflakeID, Dict[str, bool]]:
        """Get permissions for multiple channels in a server.

        Overrides are fetched with set-based queries (one family for the
        caller's member overrides, one for their role overrides) instead of
        one query per ``(channel, role)`` pair.  Both channel and role id lists
        are bound in bounded chunks so a full channel listing can never blow
        past SQLite's variable ceiling.  The result is identical to one huge
        query: role overrides accumulate per channel before the
        position-ordered sort, and the member override still wins last.
        """
        if not channel_ids:
            return {}

        # Membership is the outer boundary of every channel-scoped override:
        # the single-channel resolver returns {} for a user who is neither a
        # member nor the owner BEFORE it applies any override. This set-based
        # sibling used to skip that boundary, resolving an empty base map for a
        # removed member and then still applying their member-targeted
        # srv_channel_overrides rows by channel id. A member override outlives
        # the membership (kick/leave deletes srv_members and srv_member_roles,
        # not the override), so a removed member kept the private channel's
        # channels.view grant -- and the batch re-warmed the shared
        # perms:{user}:{server}:{channel} tier with it, feeding the bypass back
        # to the single-channel resolver. Fail closed exactly like
        # get_permissions: no membership (or ownership) -> no permissions.
        if not self.manager._is_member(server_id, user_id):
            return {}

        # 1. Base permissions: resolved once for the whole batch.
        base_perms = self.get_permissions(user_id, server_id)

        # The timeout gate is part of the permission verdict, not just this
        # call's payload: every per-channel result below is written into the
        # shared ``perms:`` cache that the single-channel resolver reads back.
        # ``base_perms`` already carries the timeout revocations get_permissions
        # applied, but a channel override ``allow`` is folded in afterwards and
        # can re-grant one of them -- so re-assert the gate after the overrides,
        # exactly in get_permissions' order. One member read serves the batch.
        # DB doubles that predate the member reader keep the old behaviour.
        member = None
        member_getter = getattr(self.manager, "get_member", None)
        if callable(member_getter):
            member = member_getter(server_id, user_id)
        clock = getattr(self.manager, "_get_timestamp", None)

        # Administrators bypass channel overrides entirely.
        if base_perms.get("administrator"):
            perms = _apply_timeout_restrictions(dict(base_perms), member, clock)
            return {cid: perms for cid in channel_ids}

        # 2. The caller's roles, used to scope and order role overrides.
        role_rows = self.manager._get_member_role_rows(server_id, user_id)
        role_ids = [r["id"] for r in role_rows]

        # Validate role_ids are integers to prevent SQL injection
        if role_ids and not all(isinstance(rid, int) for rid in role_ids):
            raise ValueError("All role IDs must be integers")

        # Role-position map so overrides can be applied LOWEST position
        # first: a higher-position role's deny must beat a lower role's
        # allow (see apply_channel_overrides ordering contract).
        role_positions = {int(r["id"]): int(r.get("position") or 0) for r in role_rows}

        # 3. Fetch every relevant override with bounded IN lists.  The
        #    placeholders are generated from the number of bound parameters,
        #    never from untrusted values, and every value is bound -- the same
        #    pattern d4905984 uses for bulk profile hydration.
        member_overrides: Dict[SnowflakeID, Dict[str, Any]] = {}
        for channel_chunk in _iter_chunks(channel_ids, _MEMBER_CHANNEL_CHUNK):
            channel_ph = ",".join("?" for _ in channel_chunk)
            member_rows = self.db.fetch_all(
                "SELECT * FROM srv_channel_overrides "
                f"WHERE channel_id IN ({channel_ph}) "
                "AND target_type = 'member' AND target_id = ?",
                (*channel_chunk, user_id),
            )
            for row in member_rows:
                member_overrides[row["channel_id"]] = dict(row)

        channel_overrides: Dict[SnowflakeID, List[Dict[str, Any]]] = {
            cid: [] for cid in channel_ids
        }
        # Both IN lists are independent sets, so partitioning either one just
        # splits the same result across more statements -- no pair is lost.
        # Accumulate every chunk before the sort below: a channel must see all
        # of the caller's role overrides, including roles in another chunk.
        for channel_chunk in _iter_chunks(channel_ids, _ROLE_CHANNEL_CHUNK):
            channel_ph = ",".join("?" for _ in channel_chunk)
            for role_chunk in _iter_chunks(role_ids, _ROLE_TARGET_CHUNK):
                role_ph = ",".join("?" for _ in role_chunk)
                role_override_rows = self.db.fetch_all(
                    "SELECT * FROM srv_channel_overrides "
                    f"WHERE channel_id IN ({channel_ph}) "
                    f"AND target_type = 'role' AND target_id IN ({role_ph})",
                    (*channel_chunk, *role_chunk),
                )
                for row in role_override_rows:
                    cid = row["channel_id"]
                    if cid in channel_overrides:
                        channel_overrides[cid].append(dict(row))

        # Lowest-position role first so the highest role's decision wins.
        for cid in channel_overrides:
            channel_overrides[cid].sort(
                key=lambda o: role_positions.get(int(o.get("target_id") or 0), 0)
            )

        # 4. Calculate permissions for each channel and warm per-channel cache.
        result: Dict[SnowflakeID, Dict[str, bool]] = {}
        for cid in channel_ids:
            perms = apply_channel_overrides(
                base_perms, channel_overrides[cid], member_overrides.get(cid)
            )
            # Timeout is the last word, mirroring get_permissions: a channel
            # override must not re-grant a suspended member's interaction
            # permission, and this verdict is about to be cached for everyone.
            _apply_timeout_restrictions(perms, member, clock)
            result[cid] = perms

            cache_key = (user_id, server_id, cid)
            self.manager._cache_set(
                self.manager._permission_cache_prefix, cache_key, perms
            )

        return result

    def get_permissions(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        channel_id: Optional[SnowflakeID] = None,
    ) -> Dict[str, bool]:
        """Get all permissions for a user in a server/channel (cached in Valkey)."""
        cache_key = f"perms:{user_id}:{server_id}:{channel_id or 0}"

        # 1. Read the PREFIXED shared tier through a bounded decoder.
        # ``srv_permission:perms:{user}:{server}:{channel}`` is a second,
        # peer-writable copy of this authoritative permission map, written by
        # ``_cache_set`` on every worker and read back by siblings through the
        # generic ``cache_get`` -> ``get_json`` -> unbounded ``json.loads``
        # path. That path used to be returned verbatim as an authz decision
        # with no byte/shape bound at all. Decode under hard ceilings instead.
        prefix = self.manager._permission_cache_prefix
        shared_key = f"{prefix}{self.manager._permission_cache_key(prefix, cache_key)}"
        mem_cached = _read_prefixed_shared_permissions(shared_key)
        if mem_cached is not None:
            return mem_cached

        # 2. Try Valkey
        from src.core.database import cache_set, valkey_available

        if valkey_available():
            perms = _read_shared_permissions(cache_key)
            if perms is not None:
                self.manager._cache_set(
                    self.manager._permission_cache_prefix, cache_key, perms
                )
                return perms

        # 3. Calculate permissions
        owner_id = self.manager._cache_get(
            self.manager._server_owner_cache_prefix, server_id
        )
        if owner_id is None:
            server_row = self.db.fetch_one(
                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                (server_id,),
            )
            if not server_row:
                return {}
            # SECURITY: only an authoritative integer owner id may attest to
            # ownership. Coercing a text/float-coded column value with int()
            # ("5", 5.9, True) laundered a non-owner member whose id matched
            # into the server owner, handing them the FULL permission set --
            # and with it the ability to grant scopes they do not hold through
            # role creation/update. Prime the cache only with a genuine int,
            # mirroring the member-presence and bulk-permission paths, and fail
            # closed on a malformed row.
            authoritative_owner_id = server_row["owner_id"]
            if type(authoritative_owner_id) is int:
                owner_id = authoritative_owner_id
                self.manager._cache_set(
                    self.manager._server_owner_cache_prefix, server_id, owner_id
                )

        # SECURITY: a cached non-int must never be coerced into an owner
        # match; type() also rejects bool, which int() would turn into
        # user id 1. The explicit None check keeps fail-closed semantics
        # for a missing/unusable cached owner id.
        is_owner = (
            owner_id is not None and type(owner_id) is int and owner_id == int(user_id)
        )

        # ONE authoritative member read for the whole resolution. It feeds the
        # role-row prefetch, the channel-override branch and the timeout gate.
        # All three are request-invariant (no membership write between them),
        # so each used to issue its own ``get_member`` -- two extra srv_members
        # + srv_member_roles reads per channel-scoped permission check. Pass it
        # to ``_get_member_role_rows`` so even an L0 role-row miss reuses the
        # row instead of re-fetching it. A supplied None is authoritative ("no
        # membership row"), never a reason to read again; the fail-closed
        # owner/override/timeout decisions below consume this same snapshot.
        member = self.manager.get_member(server_id, user_id)
        role_rows = self.manager._get_member_role_rows(
            server_id, user_id, member=member
        )
        base_perms = calculate_base_permissions(role_rows, is_owner)

        # The server owner is an administrator even if a legacy or partially
        # restored database is missing the owner's membership row. Keep the
        # base permissions in that case, but do not return early: timeout
        # restrictions below must still be evaluated.
        result = base_perms
        if channel_id:
            if not member:
                if not is_owner:
                    return {}
                member = None
            if member is None:
                role_ids = []
                role_overrides = []
                member_override = None
            elif base_perms.get("administrator"):
                # An administrator's base set already grants every permission
                # and ``apply_channel_overrides`` ignores channel overrides
                # entirely for it (returning the full vocabulary). Hydrating
                # them here -- a chunked role-override scan plus a
                # member-override read per channel -- was discarded work on
                # every cold channel-scoped resolution. Skip both reads; the
                # call below still yields the identical full permission map.
                role_overrides = []
                member_override = None
            else:
                role_ids = [r["id"] for r in role_rows]
                role_overrides = []
                if role_ids:
                    if not all(isinstance(rid, int) for rid in role_ids):
                        raise ValueError("All role IDs must be integers")
                    # A member can hold an attacker-growable number of roles
                    # (roles are created and assigned in bulk). Binding one
                    # placeholder per role on this per-request permission path
                    # crossed SQLite's variable ceiling and gave the planner a
                    # giant IN list. Chunk the ids so every statement stays at
                    # or below the shared bind budget; this query binds
                    # channel_id plus the role chunk, hence _MEMBER_CHANNEL_CHUNK.
                    # De-duplicate (preserving order) so an id repeated across
                    # chunks cannot duplicate an override row in the result.
                    role_positions = {
                        int(r["id"]): int(r.get("position") or 0) for r in role_rows
                    }
                    unique_role_ids = list(dict.fromkeys(role_ids))
                    for role_chunk in _iter_chunks(
                        unique_role_ids, _MEMBER_CHANNEL_CHUNK
                    ):
                        role_ph = ",".join("?" for _ in role_chunk)
                        override_rows = self.db.fetch_all(
                            "SELECT * FROM srv_channel_overrides "
                            f"WHERE channel_id = ? AND target_type = 'role' "
                            f"AND target_id IN ({role_ph})",
                            (channel_id, *role_chunk),
                        )
                        role_overrides.extend(dict(row) for row in override_rows)
                    # Lowest-position role first so a higher role's deny
                    # beats a lower role's allow (apply_channel_overrides
                    # applies them in the order given). Sorting after every
                    # chunk is accumulated preserves the single-query order.
                    role_overrides.sort(
                        key=lambda o: role_positions.get(
                            int(o.get("target_id") or 0), 0
                        ),
                    )

                member_override_row = self.db.fetch_one(
                    """SELECT * FROM srv_channel_overrides
                       WHERE channel_id = ? AND target_type = 'member' AND target_id = ?""",
                    (channel_id, user_id),
                )
                member_override = (
                    dict(member_override_row) if member_override_row else None
                )

            result = apply_channel_overrides(
                base_perms, role_overrides, member_override
            )

        # 4. Check for timeout. Channel overrides (if any) were already applied
        #    above; here we only revoke the interaction permissions of a timed-out
        #    member on top of the resolved permission set. Reuse the single row
        #    loaded above (it may be a cached plain dict, so the helper
        #    normalizes before touching attributes) instead of fetching the
        #    same member again. The clock is optional: a manager without it
        #    (or a member without a timeout) must not fail resolution, and a
        #    pending timeout without a usable clock fails closed in the helper.
        _apply_timeout_restrictions(
            result, member, getattr(self.manager, "_get_timestamp", None)
        )

        # 5. Cache result
        self.manager._cache_set(
            self.manager._permission_cache_prefix, cache_key, result
        )
        if valkey_available():
            cache_set(cache_key, result, ttl=60)

        return result

    # Role/permission mutations invalidate the whole ``has_perm:*`` verdict
    # namespace at once, and this verdict is queried from many request threads
    # simultaneously (message/poll hydration, audience + notification fan-out).
    # Without coalescing, that mass invalidation makes every thread re-run the
    # DB-backed ``get_permissions`` resolver for the same cold key -- a
    # thundering-herd availability spike. Collapse concurrent cold misses to a
    # single authoritative computation. Authorization semantics are unchanged:
    # single-flight shares one verified verdict, keyed by the full call identity.
    @cached(ttl=10, prefix="has_perm", single_flight=True)
    def _compute_has_permission(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        permission: str,
        channel_id: Optional[SnowflakeID] = None,
    ) -> bool:
        """Resolve a permission from the authoritative snapshot (cached tier)."""
        permissions = self.get_permissions(user_id, server_id, channel_id)
        return check_permission(permissions, permission)

    def has_permission(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        permission: str,
        channel_id: Optional[SnowflakeID] = None,
    ) -> bool:
        """Check if a user has a permission in a server/channel.

        Channel-scoped checks are the hot path: message-list hydration, poll
        hydration, event-audience resolution and notification fan-out all ask
        the same ``(user, channel, permission)`` question repeatedly. Answer it
        from a bounded, role-version-keyed L1 memo so a burst pays for one
        authoritative resolution. The memo is invalidated the instant any
        role/membership/override change bumps the scope's epoch (see
        ``channel_access_cache``), so a revoked permission can never be served
        from a stale grant. Server-scoped checks (no channel) keep using the
        underlying cached resolver directly.

        Any cache error degrades to the authoritative computation, which alone
        decides grant-vs-deny: a broken memo can never synthesize a grant.
        """
        if channel_id is None:
            return self._compute_has_permission(user_id, server_id, permission, None)

        cache = get_channel_access_cache()
        # Capture the decision identity BEFORE the (slow, DB-backed) resolver
        # runs. ``put`` files the result under this exact version: when a
        # channel override is rewritten, a role changes or a member is kicked
        # while the resolution is in flight, the mutation's epoch bump retires
        # the captured key, so a pre-revocation ALLOW cannot be replayed under
        # the new epoch for the rest of the decision TTL.
        try:
            version = cache.version(int(server_id), int(user_id))
        except Exception:
            version = None  # cache unusable: skip filing, never guess a version
        try:
            cached = cache.get(
                int(server_id), int(user_id), int(channel_id), permission
            )
            if cached is not None:
                return cached
        except Exception:
            # Fail closed to the authoritative resolver; never infer a grant.
            pass

        decision = bool(
            self._compute_has_permission(user_id, server_id, permission, channel_id)
        )
        if version is not None:
            try:
                cache.put(
                    int(server_id),
                    int(user_id),
                    int(channel_id),
                    permission,
                    decision,
                    version=version,
                )
            except Exception:
                pass
        return decision
