import json
from typing import Any, Optional, List

import utils.logger as logger
from src.core.base import SnowflakeID
from src.core.database import (
    cache_get,
    cache_set,
    cache_delete,
    invalidate_pattern,
    valkey_available,
)

from ..models import (
    Server,
    ChannelType,
    AuditLogAction,
    DEFAULT_EVERYONE_PERMISSIONS,
)
from ..exceptions import (
    ServerNotFoundError,
    ServerAccessDeniedError,
    ChannelNotFoundError,
    InvalidServerNameError,
    MemberNotFoundError,
    ServerLimitReachedError,
)
from src.core.database.cache import cached
from src.core.servers.validation import (
    validate_server_description,
    validate_server_media_url,
)
from .converters import _row_to_server, _server_to_dict, _dict_to_server
from .member_count_cache import prime_member_counts, invalidate_member_count_cache
from .list_counts import prime_server_list_counts
from .protocol import ServerProtocol


# Both server-list reads page one caller's servers ordered by name. Membership
# is an uncorrelated IN subquery, not a correlated EXISTS: there is no index on
# srv_servers(name), so with EXISTS the planner scans *every* non-deleted
# server, probes membership for each, and only then sorts and applies the
# LIMIT. The IN subquery is evaluated once from idx_srv_members_user (the
# caller's memberships) and each hit is a srv_servers primary-key seek, so the
# work scales with how many servers the caller belongs to, not with the total
# server count. srv_members is UNIQUE(server_id, user_id), so the subquery
# cannot duplicate rows and the result set is identical to the EXISTS form.
_USER_SERVERS_QUERY = """
    SELECT s.*
    FROM srv_servers s
    WHERE s.deleted = 0
      AND s.id IN (
          SELECT server_id FROM srv_members WHERE user_id = ?
      )
    ORDER BY s.name
    LIMIT ?
"""

_USER_SERVER_IDS_QUERY = """
    SELECT s.id
    FROM srv_servers s
    WHERE s.deleted = 0
      AND s.id IN (
          SELECT server_id FROM srv_members WHERE user_id = ?
      )
    ORDER BY s.name
    LIMIT ?
"""


def _is_genuine_server_owner(server: Any, user_id: SnowflakeID) -> bool:
    """Only a genuine ``int`` owner id from the authoritative row proves ownership.

    ``_row_to_server`` copies ``srv_servers.owner_id`` verbatim.  A
    malformed-but-coercible value (a float id such as ``100.0``, ``True``, or
    ``"100"``) compares equal to a *different* caller's genuine integer id,
    so the loose ``server.owner_id != user_id`` check let that caller pass the
    owner-only gate in ``delete_server`` / ``transfer_ownership`` and land a
    destructive write.  Fail closed when the row cannot attest to a plain
    integer owner.  ``type()`` (not ``isinstance``) also rejects ``bool``.
    """
    if server is None:
        return False
    owner_id = getattr(server, "owner_id", None)
    if type(owner_id) is not int:
        return False
    return owner_id == int(user_id)


class ServerOpsMixin(ServerProtocol):
    """Mixin for server CRUD operations."""

    def _audit_server_update_denial(
        self, user_id: SnowflakeID, server_id: SnowflakeID, reason: str
    ) -> None:
        """Record a refused server-settings update in the forced DB audit sink.

        Successful updates write a ``SERVER_UPDATE`` row to ``srv_audit_log``;
        the refusal used to be silent. Only one fixed reason reaches the sink
        -- never a submitted server name, description, icon URL, changes
        payload or raw IP -- and a failed audit write must never turn the
        refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self._db,
                user_id,
                "server.update",
                "server",
                server_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit server-update denial: {exc}")

    def create_server(
        self,
        owner_id: SnowflakeID,
        name: str,
        description: Optional[str] = None,
        icon_url: Optional[str] = None,
        is_public: Optional[bool] = None,
    ) -> Server:
        """Create a new server."""
        # Re-validate the media URL at the core boundary: the HTTP schema does
        # this too, but direct callers (fixtures, gateway, imports) must not be
        # able to persist an SSRF vector or a non-http(s) scheme.
        icon_url = validate_server_media_url(icon_url, "Server icon URL")

        if not name or not name.strip():
            raise InvalidServerNameError("Server name cannot be empty")

        name = name.strip()
        min_len = self._config.get("server_name_min_length", 2)
        max_len = self._config.get("server_name_max_length", 100)

        if len(name) < min_len:
            raise InvalidServerNameError(
                f"Server name must be at least {min_len} characters", name
            )
        if len(name) > max_len:
            raise InvalidServerNameError(
                f"Server name too long (max {max_len} characters)", name
            )

        # Enforce the per-user server limit. A finite license "max_servers"
        # value overrides the configured "max_servers_per_user"; free tier is
        # not restricted (preserves prior behaviour).
        #
        # Fail CLOSED when the license gate cannot be evaluated: an unavailable
        # licensing module or an uninitialised license manager used to be
        # swallowed by ``except: pass``, which dropped *every* cap and let a
        # single owner create unlimited servers (bypassing a paid license's
        # ``max_servers`` ceiling). Fall back to the configured baseline cap.
        _server_cap = -1
        try:
            from utils.licensing import (
                get_license_limit,
                is_free_tier,
                is_limit_enforced,
            )

            if not is_free_tier():
                _server_cap = get_license_limit("max_servers", default=-1)
                if not is_limit_enforced(_server_cap):
                    _server_cap = int(self._config.get("max_servers_per_user", 100))
        except (RuntimeError, ImportError):
            # Licensing is unavailable/misconfigured: do not grant an unbounded
            # allowance. Enforce the operator-configured per-user cap instead.
            _server_cap = int(self._config.get("max_servers_per_user", 100))

        # ``is_limit_enforced(int)`` is exactly ``value >= 0``; by this point
        # ``_server_cap`` is always an int (license value or configured cap).
        if _server_cap >= 0:
            _row = self._db.fetch_one(
                "SELECT COUNT(*) AS c FROM srv_servers WHERE owner_id = ?",
                (owner_id,),
            )
            _owned = int(_row["c"]) if _row else 0
            if _owned >= _server_cap:
                raise ServerLimitReachedError(
                    f"Server limit reached: you may create at most "
                    f"{_server_cap} servers.",
                    _server_cap,
                )

        description = validate_server_description(description)

        now = self._get_timestamp()
        server_id = self._generate_id()

        description_encrypted = None
        if description:
            if self._encrypt_descriptions:
                from src.utils.encryption import encrypt_data

                description_encrypted = encrypt_data(description)
            else:
                description_encrypted = description

        # SECURITY: creating a server mints its @everyone default role, the
        # owner's member/role grant and the default channel as SEPARATE
        # autocommit writes (SQLite runs with isolation_level=None). A failure
        # after the srv_servers INSERT used to leave an orphan server with no
        # owner member and no default role: nobody could administer or even
        # see it, and no cleanup path retired it. Hold the whole creation in
        # ONE transaction so any failed write rolls it back. DB doubles without
        # transaction control keep the legacy autocommit behaviour.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            self._db.execute(
                """INSERT INTO srv_servers
                   (id, name, owner_id, description_encrypted, icon_url, is_public,
                    created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    server_id,
                    name,
                    owner_id,
                    description_encrypted,
                    icon_url,
                    1 if is_public else 0,
                    now,
                    now,
                ),
            )

            role_id = self._generate_id()
            self._db.execute(
                """INSERT INTO srv_roles
                   (id, server_id, name, permissions, position, is_default, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    role_id,
                    server_id,
                    "@everyone",
                    json.dumps(DEFAULT_EVERYONE_PERMISSIONS),
                    0,
                    1,
                    now,
                    now,
                ),
            )

            self._db.execute(
                "UPDATE srv_servers SET default_role_id = ? WHERE id = ?",
                (role_id, server_id),
            )

            logger.debug(
                f"create_server: sid={server_id}, owner={owner_id}, role_id={role_id}"
            )

            member_id = self._generate_id()
            self._db.execute(
                """INSERT INTO srv_members
                   (id, server_id, user_id, joined_at, updated_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (member_id, server_id, owner_id, now, now),
            )

            mr_id = self._generate_id()
            self._db.execute(
                """INSERT INTO srv_member_roles (id, member_id, role_id, assigned_at)
                   VALUES (?, ?, ?, ?)""",
                (mr_id, member_id, role_id, now),
            )

            logger.debug(
                f"create_server: sid={server_id}, owner={owner_id}, member_id={member_id}"
            )

            self._cache_invalidate(self._member_cache_prefix, f"{server_id}:{owner_id}")
            self._cache_invalidate(
                self._member_roles_cache_prefix, f"{server_id}:{owner_id}"
            )
            self._cache_invalidate(
                self._permission_cache_prefix, f"{owner_id}:{server_id}:"
            )
            # Creating a server inserts its owner as the first member; no cached
            # count for this brand-new id can exist, but clear defensively so a
            # listing primed from a stale id can never serve an old value.
            invalidate_member_count_cache()

            if valkey_available():
                cache_delete(f"user_servers:{owner_id}")
                cache_delete(f"server:{server_id}")
                cache_delete(f"server_channels:{server_id}")

            channel_id = self._generate_id()
            self._db.execute(
                """INSERT INTO srv_channels
                   (id, server_id, name, channel_type, position, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (channel_id, server_id, "general", ChannelType.TEXT.value, 0, now, now),
            )

            if self._messaging:
                conv = (
                    self._messaging.create_server_channel_conversation(
                        server_id, channel_id
                    )
                    if hasattr(self._messaging, "create_server_channel_conversation")
                    else None
                )
                if conv:
                    self._db.execute(
                        "UPDATE srv_channels SET conversation_id = ? WHERE id = ?",
                        (conv.id, channel_id),
                    )

            self._db.execute(
                "UPDATE srv_servers SET system_channel_id = ? WHERE id = ?",
                (channel_id, server_id),
            )

            try:
                import src.core.automod as automod

                automod.ensure_default_rules(server_id, owner_id)
            except Exception as e:
                logger.warning(
                    f"Failed to initialize default automod rules for server {server_id}: {e}"
                )

            self._log_audit(server_id, owner_id, AuditLogAction.SERVER_CREATE)
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise

        logger.debug(f"Created server {server_id} for owner {owner_id}")

        result = self.get_server(server_id, owner_id)
        assert result is not None
        return result

    def get_server(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Server]:
        """Get a server by ID if user has access (cached for 5 minutes)."""
        logger.debug(f"get_server: sid={server_id}, uid={user_id}")
        is_member = self._is_member(server_id, user_id)
        if not is_member:
            logger.warning(
                f"get_server: user {user_id} is NOT a member of server {server_id}"
            )
            return None

        cache_key = f"server:{server_id}"
        if valkey_available():
            cached = cache_get(cache_key)
            if cached:
                logger.debug(f"get_server: cache hit for {server_id}")
                try:
                    return _dict_to_server(cached)
                except Exception:
                    # Peer-written entry failed hydration validation
                    # (coerced types / wrong shape). Purge it and fall
                    # through to the DB row instead of crashing every
                    # read of this server until the TTL expires.
                    try:
                        cache_delete(cache_key)
                    except Exception as delete_error:
                        logger.debug(
                            f"get_server: corrupt cache purge failed: {delete_error}"
                        )

        row = self._db.fetch_one(
            """SELECT s.*,
                      (SELECT COUNT(*) FROM srv_members WHERE server_id = s.id) as member_count,
                      (SELECT COUNT(*) FROM srv_channels WHERE server_id = s.id AND deleted = 0) as channel_count,
                      (SELECT COUNT(*) FROM srv_roles WHERE server_id = s.id AND deleted = 0) as role_count
               FROM srv_servers s
               WHERE s.id = ? AND s.deleted = 0""",
            (server_id,),
        )

        if not row:
            logger.debug(
                f"get_server: server {server_id} NOT FOUND in database (or deleted)"
            )
            return None
        server = _row_to_server(row, self._encrypt_descriptions)

        if valkey_available():
            cache_set(cache_key, _server_to_dict(server), ttl=300)

        return server

    @cached(ttl=15, prefix="user_servers", single_flight=True)
    def get_servers(self, user_id: SnowflakeID, limit: int = 100) -> List[Server]:
        """Get all servers a user is a member of with optimized count fetching (cached)."""
        # Clamp from below too: SQLite treats LIMIT -1 as *unlimited*, so a
        # negative limit would bypass the page cap and dump the whole list.
        limit = max(0, min(limit, 200))

        # One row per server; see _USER_SERVERS_QUERY above for why membership
        # is an uncorrelated IN subquery rather than a correlated EXISTS.
        #
        # None of the three display counts is a correlated subquery here. The
        # member count comes from a bounded, short-TTL per-server cache (see
        # member_count_cache) whose misses are resolved in one batched query;
        # join/leave mutations invalidate it. The channel/role counts are
        # hydrated for the whole page by one grouped aggregate over the page's
        # ids (bounded IN chunks, fail-closed per-id fallback) in list_counts.
        rows = self._db.fetch_all(_USER_SERVERS_QUERY, (user_id, limit))
        if not rows:
            return []

        page_ids = [row["id"] for row in rows]
        list_counts = prime_server_list_counts(self._db, page_ids)
        member_counts = prime_member_counts(self._db, page_ids)
        servers = []
        for row in rows:
            data = dict(row)
            counts = list_counts[int(row["id"])]
            data["channel_count"] = counts["channel_count"]
            data["role_count"] = counts["role_count"]
            data["member_count"] = member_counts[int(row["id"])]
            servers.append(_row_to_server(data, self._encrypt_descriptions))
        return servers

    def get_server_ids(
        self, user_id: SnowflakeID, limit: int = 100
    ) -> List[SnowflakeID]:
        """Ids of the servers a user is a member of, and nothing else.

        The id-only counterpart of :meth:`get_servers` for callers that need
        the membership set itself (the ``GET /users/@me/audit-logs`` server
        fan-out) rather than hydrated ``Server`` rows. ``get_servers``
        decrypts every description, parses every metadata blob and runs the
        grouped channel/role/member count hydrations; a caller that only
        reads ``.id`` off each row paid all of that per cold read. This
        projects ``s.id`` alone: the same ``deleted = 0`` visibility gate,
        the same membership set (one row per server even with duplicate
        membership rows, resolved by the uncorrelated IN subquery over
        ``idx_srv_members_user``) and the same ``ORDER BY name`` page, in a
        single indexed query with no per-row work.

        Deliberately uncached (unlike ``get_servers``): one point-cost query
        is cheaper than the cold full hydration it replaces, and an uncached
        membership set can never lag a join/leave behind a TTL the way a
        second cached listing tier would. The page clamp mirrors
        ``get_servers`` exactly, including the below-zero clamp SQLite's
        ``LIMIT -1`` (unlimited) needs.
        """
        limit = max(0, min(limit, 200))
        rows = self._db.fetch_all(_USER_SERVER_IDS_QUERY, (user_id, limit))
        return [row["id"] for row in rows or []]

    def server_exists(self, server_id: SnowflakeID) -> bool:
        """Check if a server exists by ID (without permission check)."""
        row = self._db.fetch_one(
            "SELECT 1 FROM srv_servers WHERE id = ? AND deleted = 0",
            (server_id,),
        )
        return row is not None

    def update_server(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: Optional[str] = None,
        description: Optional[str] = None,
        icon_url: Optional[str] = None,
        default_channel_id: Optional[SnowflakeID] = None,
        system_channel_id: Optional[SnowflakeID] = None,
        verification_level: Optional[int] = None,
        default_message_notifications: Optional[int] = None,
        max_reactions_per_message: Optional[int] = None,
    ) -> Server:
        """Update server settings."""
        server = self.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        # Original gate, kept intact: fail fast on every backend before doing
        # any transaction work. It is re-run under a per-server advisory lock
        # immediately before the write (see the ``if updates`` block below),
        # because a role JSON / owner / override gate cannot be re-asserted with
        # a WHERE predicate the way the creator/owner guards can.
        try:
            self.require_permission(user_id, server_id, "server.manage")
        except Exception:
            # A caller without a server-wide server.manage grant is refused
            # here. The success path writes a SERVER_UPDATE row, so the
            # refusal must leave the same forced-DB operator trail with a
            # single fixed reason instead of an invisible 403.
            self._audit_server_update_denial(user_id, server_id, "server_update_denied")
            raise

        updates = []
        params = []
        changes = {}

        if name is not None:
            name = self._validate_server_name(name)
            updates.append("name = ?")
            params.append(name)
            changes["name"] = {"old": server.name, "new": name}

        if description is not None:
            # The validator only returns None for a None input, so the fallback
            # below never changes the value; it keeps the encrypted-write path
            # typed as ``str`` instead of ``str | None``.
            description = validate_server_description(description) or description
            if self._encrypt_descriptions:
                from src.utils.encryption import encrypt_data

                description_encrypted = encrypt_data(description)
            else:
                description_encrypted = description
            updates.append("description_encrypted = ?")
            params.append(description_encrypted)
            changes["description"] = {"old": server.description, "new": description}

        if icon_url is not None:
            icon_url = validate_server_media_url(icon_url, "Server icon URL")
            updates.append("icon_url = ?")
            params.append(icon_url)
            changes["icon_url"] = {"old": server.icon_url, "new": icon_url}

        if default_channel_id is not None:
            if default_channel_id != 0:
                channel = self._db.fetch_one(
                    "SELECT 1 FROM srv_channels WHERE id = ? AND server_id = ? AND deleted = 0",
                    (default_channel_id, server_id),
                )
                if not channel:
                    raise ChannelNotFoundError(
                        "Default channel not found in this server"
                    )
            updates.append("default_channel_id = ?")
            params.append(default_channel_id if default_channel_id != 0 else None)
            changes["default_channel_id"] = {
                "old": server.default_channel_id,
                "new": default_channel_id,
            }

        if system_channel_id is not None:
            try:
                scid = int(system_channel_id)
            except (ValueError, TypeError):
                raise ValueError("system_channel_id must be a valid channel id")
            if scid == 0:
                # Sentinel 0 clears the system channel.
                updates.append("system_channel_id = ?")
                params.append(None)
                changes["system_channel_id"] = {
                    "old": server.system_channel_id,
                    "new": None,
                }
            else:
                channel = self._db.fetch_one(
                    "SELECT 1 FROM srv_channels WHERE id = ? AND server_id = ? AND deleted = 0",
                    (scid, server_id),
                )
                if not channel:
                    raise ChannelNotFoundError(
                        "System channel not found in this server"
                    )
                updates.append("system_channel_id = ?")
                params.append(scid)
                changes["system_channel_id"] = {
                    "old": server.system_channel_id,
                    "new": scid,
                }

        if verification_level is not None:
            if not 0 <= int(verification_level) <= 4:
                raise ValueError("verification_level must be between 0 and 4")
            updates.append("verification_level = ?")
            params.append(int(verification_level))
            changes["verification_level"] = {
                "old": server.verification_level,
                "new": verification_level,
            }

        if default_message_notifications is not None:
            if not 0 <= int(default_message_notifications) <= 1:
                raise ValueError(
                    "default_message_notifications must be between 0 and 1"
                )
            updates.append("default_message_notifications = ?")
            params.append(int(default_message_notifications))
            changes["default_message_notifications"] = {
                "old": server.default_message_notifications,
                "new": default_message_notifications,
            }

        if max_reactions_per_message is not None:
            if not 1 <= int(max_reactions_per_message) <= 200:
                raise ValueError("max_reactions_per_message must be between 1 and 200")
            updates.append("max_reactions_per_message = ?")
            params.append(int(max_reactions_per_message))
            changes["max_reactions_per_message"] = {
                "old": server.max_reactions_per_message,
                "new": max_reactions_per_message,
            }

        if updates:
            # Only these columns are ever appended to ``updates`` above, so
            # the allow-list stays in sync with the builder by construction.
            allowed_columns = {
                "name",
                "description_encrypted",
                "icon_url",
                "default_channel_id",
                "system_channel_id",
                "verification_level",
                "default_message_notifications",
                "max_reactions_per_message",
            }
            # Single atomic UPDATE: one statement assigns every changed
            # column plus updated_at, so a mid-update failure cannot leave a
            # half-written row and the write costs one round trip instead of
            # one per column. Column names come only from the allow-list
            # (values stay parameterized) and the SET clause is joined, so
            # the static SQL-guard audit keeps passing.
            set_columns = []
            set_params = []
            for update, value in zip(updates, params):
                col_name = update.split(" = ")[0]
                if col_name not in allowed_columns:
                    raise ValueError(f"Invalid column name: {col_name}")
                set_columns.append(col_name)
                set_params.append(value)
            now = self._get_timestamp()
            set_columns.append("updated_at")
            set_params.append(now)
            set_clause = ", ".join(f"{col} = ?" for col in set_columns)
            query = "UPDATE srv_servers SET " + set_clause + " WHERE id = ?"

            # ``server.manage`` comes from role JSON + the owner shortcut +
            # overrides, so it cannot be re-asserted by the UPDATE's WHERE
            # clause. Hold a per-server advisory lock across the authoritative
            # re-check and the write so a concurrent role/permission change
            # cannot land in that gap. SQLite serialises the write itself;
            # PostgreSQL READ COMMITTED needs the advisory lock.
            # Namespace 143 is reserved for the server-settings *permission*
            # guard, distinct from all quota namespaces (140/141/150/...).
            # Masking to 30 bits keeps the second key in signed int4 range.
            is_postgres = getattr(self._db, "type", "") == "postgres"
            if is_postgres:
                self._db.begin_transaction()
                try:
                    self._db.execute(
                        "SELECT pg_advisory_xact_lock(?, ?)",
                        (143, int(server_id) & 0x3FFFFFFF),
                    )
                except Exception:
                    self._db.rollback()
                    raise
            try:
                if not is_postgres:
                    self._db.begin_transaction()

                # Authoritative re-check under the lock.
                self.require_permission(user_id, server_id, "server.manage")

                cursor = self._db.execute(query, (*set_params, server_id))
                if getattr(cursor, "rowcount", 0) == 0:
                    raise ServerNotFoundError(
                        "Server changed concurrently; refusing to update"
                    )

                self._log_audit(
                    server_id,
                    user_id,
                    AuditLogAction.SERVER_UPDATE,
                    "server",
                    server_id,
                    changes,
                )
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

            if valkey_available():
                cache_delete(f"server:{server_id}")
                # Server rows embed in the per-user server-list tiers
                # (@cached get_servers -> "user_servers:*", and the API-layer
                # GET /servers cache "user_servers_api:*"); drop them too so
                # PATCHes reflect promptly instead of after their TTLs.
                invalidate_pattern("user_servers:*")
                invalidate_pattern("user_servers_api:*")

        result = self.get_server(server_id, user_id)
        assert result is not None
        return result

    def delete_server(self, user_id: SnowflakeID, server_id: SnowflakeID) -> bool:
        """Delete a server (owner only)."""
        server = self.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        if not _is_genuine_server_owner(server, user_id):
            raise ServerAccessDeniedError("Only the owner can delete the server")

        now = self._get_timestamp()
        # Ownership can be transferred between the read above and this write.
        # Bind the soft-delete to the authoritative owner predicate so a former
        # owner cannot delete a server that now belongs to someone else, and
        # fail closed when the guarded update matches no row.
        cursor = self._db.execute(
            "UPDATE srv_servers SET deleted = 1, deleted_at = ? "
            "WHERE id = ? AND owner_id = ?",
            (now, server_id, int(user_id)),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            raise ServerAccessDeniedError(
                "Server ownership changed concurrently; refusing to delete"
            )

        # A soft-delete leaves srv_members rows intact, but every member's
        # cached authorization and membership state is now stale: the server
        # no longer exists. Enumerate the authoritative member ids and run the
        # same revocation funnel used by kick/ban/leave/reap for each one;
        # otherwise all members keep warm permission, membership, roster and
        # server-list verdicts for the cache TTLs. Include the owner explicitly
        # in case a legacy database lacks their membership row. A malformed row
        # must not abort the sweep after the delete has already landed.
        member_ids = {int(user_id)}
        rows = self._db.fetch_all(
            "SELECT user_id FROM srv_members WHERE server_id = ?", (server_id,)
        )
        for row in rows:
            try:
                member_ids.add(int(row["user_id"]))
            except (KeyError, TypeError, ValueError):
                continue
        # The revocation funnel also clears server-wide/global tiers that do
        # not depend on the member id. Calling the full funnel once per member
        # repeated the same invalidation once for every member of the server.
        # Mark this as a bulk sweep so the funnel only evicts identity-scoped
        # keys; every shared tier is cleared exactly once below.
        self._bulk_member_revocation = True
        try:
            for member_id in member_ids:
                self._invalidate_member_caches(server_id, member_id)
        finally:
            self._bulk_member_revocation = False

        # Server-wide tiers are not keyed to a single member (cached owner
        # verdicts, role permission sets, roster pages, the channel-view epoch
        # and the fan-out member lists), so clear them once as well even if the
        # server happens to have no member rows.
        self._invalidate_owner_cache(server_id)
        self._invalidate_server_permission_caches(server_id)
        # ``srv_permission:`` also carries non-``perms:`` keys (e.g. the
        # ``{owner}:{server}:`` probe written at creation), so drop the whole
        # server-scoped namespace, not just the ``perms:`` sub-tier.
        invalidate_pattern(f"srv_permission:*:{server_id}:*")
        # ``_invalidate_server_permission_caches`` above already drops the
        # per-viewer roster pages and the ``server_members_api`` list for the
        # whole server; clearing either again here would repeat the identical
        # shared-tier invalidation in this bulk request. The two channel-list
        # tiers are NOT part of that helper, so clear each exactly once here.
        invalidate_pattern("server_channels:*")
        invalidate_pattern("server_channels_api:*")
        invalidate_member_count_cache()
        # ``_invalidate_server_permission_caches`` already drops ``has_perm:*``
        # for the whole server; the former explicit repeat is removed.

        from ..channel_access_cache import get_channel_access_cache

        get_channel_access_cache().bump(int(server_id))

        # cache_delete clears both the Valkey and in-memory tiers (and the
        # coalescing state), so the server row must not stay warm merely
        # because the backend is unavailable -- clear it unconditionally.
        cache_delete(f"server:{server_id}")

        self._log_audit(server_id, user_id, AuditLogAction.SERVER_DELETE)

        logger.debug(f"Deleted server {server_id}")
        return True

    def transfer_ownership(
        self, user_id: SnowflakeID, server_id: SnowflakeID, new_owner_id: SnowflakeID
    ) -> Server:
        """Transfer server ownership to another member."""
        server = self.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        if not _is_genuine_server_owner(server, user_id):
            raise ServerAccessDeniedError("Only the owner can transfer ownership")

        if not self._is_member(server_id, new_owner_id):
            raise MemberNotFoundError("New owner must be a member of the server")

        # Ownership is the mutation behind every owner shortcut in the RBAC
        # and moderation verdicts: ``get_permissions`` returns the full
        # permission set while ``owner_id`` matches, and the role/member/
        # override writers hold the shared 142 -> 143 advisory locks across
        # their under-lock owner re-derivation. A transfer that takes neither
        # lock can commit inside such a section, leaving the pre-transfer
        # owner verdict in force for the write that follows (7aefc695 patched
        # one reader; the window is inherent to every reader that re-checks
        # before writing). Join the same guard in the fixed 142 -> 143 order so
        # a transfer is ordered before or after every cooperative gated write,
        # never inside it. SQLite serialises writers with its own write lock.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(server_id) & 0x3FFFFFFF),
                )
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            # Ownership and target membership can both change between the
            # checks above and this write. Bind the transfer to the
            # authoritative conditions so a former owner cannot reassign a
            # server that has since moved, and a kicked target cannot be made
            # owner. Fail closed on a lost race. (Mirrors ``get_server``'s
            # deleted = 0 visibility gate.) The advisory guard above serialises
            # this with the gated writers; this predicate is what makes the
            # transfer itself safe against a concurrent transfer/delete/kick.
            cursor = self._db.execute(
                "UPDATE srv_servers SET owner_id = ?, updated_at = ? "
                "WHERE id = ? AND deleted = 0 AND owner_id = ? "
                "AND EXISTS (SELECT 1 FROM srv_members "
                "WHERE server_id = srv_servers.id AND user_id = ?)",
                (
                    new_owner_id,
                    self._get_timestamp(),
                    server_id,
                    int(user_id),
                    int(new_owner_id),
                ),
            )
            if getattr(cursor, "rowcount", 0) == 0:
                raise ServerAccessDeniedError(
                    "Server owner or target membership changed concurrently; "
                    "refusing to transfer ownership"
                )

            self._log_audit(
                server_id,
                user_id,
                AuditLogAction.SERVER_UPDATE,
                "server",
                server_id,
                {"owner_id": {"old": user_id, "new": new_owner_id}},
            )
            # Only PostgreSQL opened a transaction (for the advisory guard).
            # SQLite keeps its historical autocommit path: its write lock
            # already serialises this statement, and a failed CAS must not
            # roll back a transaction the caller owns.
            if is_postgres:
                self._db.commit()
        except Exception:
            if is_postgres:
                self._db.rollback()
            raise

        # Ownership feeds several caches; clear them all so the transfer takes
        # effect immediately rather than after the relevant TTL. In particular
        # the old owner must not keep ``is_owner=True`` administrator access.
        self._invalidate_owner_cache(server_id)
        # ``server:{id}`` embeds owner_id in the serialized Server row.
        cache_delete(f"server:{server_id}")
        self._invalidate_permission_caches(server_id, user_id)
        self._invalidate_permission_caches(server_id, new_owner_id)
        # Ownership is an authorization-relevant field: the cached Member
        # snapshots (``member_data:*``) and both per-viewer roster tiers
        # embed data filled behind ownership/membership gates. Sibling
        # member/server mutations (update_member, the role-wide funnel,
        # join/kick/ban and channel overrides) evict these tiers at the
        # write boundary; core-only ownership-transfer callers
        # (admin/bot/automation) never traverse an HTTP helper, so evict
        # here. Fail closed: a miss recomputes from the authoritative
        # tables.
        invalidate_pattern(f"member_data:*{user_id}*")
        invalidate_pattern(f"member_data:*{new_owner_id}*")
        invalidate_pattern("server_members_api:*")
        self._invalidate_roster_caches(server_id)

        updated_server = self.get_server(server_id, new_owner_id)
        assert updated_server is not None
        return updated_server
