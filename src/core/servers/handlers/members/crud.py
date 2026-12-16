"""Membership lookup and mutation for server members."""

from typing import Any, List, Optional

from src.core.base import SnowflakeID
from ...models import AuditLogAction, ChannelType, Member
from ...exceptions import (
    CannotModifyOwnerError,
    MemberExistsError,
    MemberNotFoundError,
    PermissionDeniedError,
    RoleHierarchyError,
    ServerNotFoundError,
    UserBannedError,
)
from ...permission_utils import can_manage_member
from src.core.database.cache import cached, invalidate_pattern
from ...manager.converters import _row_to_member
import utils.logger as logger

# CORRECTNESS FIX: get_member is wrapped in @cached; with allowlist-only cache
# reconstruction an unregistered dataclass comes back from a cache hit as a
# plain dict, crashing attribute-style consumers (e.g. role_handler's
# member.timeout_until). Register the type so hits reconstruct properly.
from src.core.database.cache.serialization import register_reconstructable_type

register_reconstructable_type(Member)


class MemberCrudMixin:
    """Membership rows: join, read, update, kick, temporary reaping."""

    manager: Any
    db: Any

    def is_member(self, server_id: SnowflakeID, user_id: SnowflakeID) -> bool:
        """Check if user is a member of server (cached in Valkey)."""
        try:
            sid = int(server_id)
            uid = int(user_id)
        except (ValueError, TypeError):
            return False

        cache_key = f"is_member:{sid}:{uid}"

        # 1. Try internal memory first
        mem_cached = self.manager._cache_get(
            self.manager._member_cache_prefix, cache_key
        )
        # The prefixed tier is peer-written into the shared cache, and the
        # sole legitimate writer stores a plain bool via ``_cache_set``.
        # Returning the cached value verbatim laundered coerced types into
        # a membership verdict: the string ``"false"``/``"0"`` is truthy, so
        # a corrupt entry granted membership to a non-member on every read.
        # Require exactly bool here; anything else is a cache miss and
        # falls through to recomputation below.
        if type(mem_cached) is bool:
            return mem_cached

        # 2. Try Valkey
        from src.core.database import cache_get, cache_set, valkey_available

        if valkey_available():
            valkey_cached = cache_get(cache_key)
            # The sole legitimate writer stores the canonical strings
            # ``"1"``/``"0"`` on this bare key (see the writes below).
            # ``bool(int(...))`` coerced anything else: ``2``/``"2"`` and
            # ``1.9`` granted membership, while ``"true"`` raised an
            # uncaught ValueError on every read until TTL expiry. Require
            # exactly those strings; anything else is a cache miss.
            if valkey_cached == "1" or valkey_cached == "0":
                is_member = valkey_cached == "1"
                self.manager._cache_set(
                    self.manager._member_cache_prefix, cache_key, is_member
                )
                return is_member

        # 3. Check if user is the owner
        owner_id = self.manager._cache_get(self.manager._server_owner_cache_prefix, sid)
        # Same peer-written tier discipline as the DB-row guard below:
        # only a genuine int may attest to ownership. ``42.0 == 42`` and
        # ``True == 1``, so a verbatim float/bool owner id would grant the
        # owner shortcut to the coerced user id.
        if owner_id is not None and type(owner_id) is not int:
            owner_id = None
        if owner_id is None:
            # Check Valkey for owner
            owner_cache_key = f"server_owner:{sid}"
            if valkey_available():
                owner_id_cached = cache_get(owner_cache_key)
                # The sole legitimate writer stores ``str(owner_id)`` for a
                # genuine positive int (see the DB-row branch below).
                # ``int(...)`` laundered floats/bools/padded strings
                # (``42.9`` -> 42, ``True`` -> 1, ``"042"`` -> 42) into a
                # genuine-looking owner id and primed it into the int
                # tier. Require the canonical decimal string instead and
                # prime only that parsed genuine int.
                if (
                    type(owner_id_cached) is str
                    and 0 < len(owner_id_cached) <= 20
                    and owner_id_cached[0] != "0"
                    and all("0" <= ch <= "9" for ch in owner_id_cached)
                ):
                    owner_id = int(owner_id_cached)
                    self.manager._cache_set(
                        self.manager._server_owner_cache_prefix, sid, owner_id
                    )

            if owner_id is None:
                row = self.db.fetch_one(
                    "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                    (sid,),
                )
                if row:
                    # SECURITY: only a genuine integer id from the authoritative
                    # srv_servers.owner_id row may attest to ownership. Coercing
                    # a malformed-but-coercible value with int() ("05"->5,
                    # 5.9->5, True->1) would launder it into a genuine cached
                    # int, granting owner-level membership here AND on every
                    # later cache hit. Prime only genuine ints; type() also
                    # rejects bool.
                    authoritative_owner_id = row["owner_id"]
                    if type(authoritative_owner_id) is int:
                        owner_id = authoritative_owner_id
                        self.manager._cache_set(
                            self.manager._server_owner_cache_prefix, sid, owner_id
                        )
                        if valkey_available():
                            cache_set(owner_cache_key, str(owner_id), ttl=3600)

        if owner_id == uid:
            self.manager._cache_set(self.manager._member_cache_prefix, cache_key, True)
            if valkey_available():
                cache_set(cache_key, "1", ttl=300)
            return True

        # 4. Final DB check
        row = self.db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?", (sid, uid)
        )
        is_member = row is not None

        # Cache result
        self.manager._cache_set(self.manager._member_cache_prefix, cache_key, is_member)
        if valkey_available():
            cache_set(cache_key, "1" if is_member else "0", ttl=300)

        return is_member

    def add_member(
        self,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
        inviter_id: Optional[SnowflakeID] = None,
        temporary: bool = False,
    ) -> Member:
        """Add a user as a member of a server.

        ``temporary`` marks a membership granted by a temporary invite; it is
        revoked when the member's last connection closes unless they were
        granted a role in the meantime (Agent 16 F9).
        """
        ban = self.db.fetch_one(
            "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?",
            (server_id, user_id),
        )
        if ban:
            raise UserBannedError("User is banned from this server")

        existing_member = self.get_member(server_id, user_id)
        if existing_member:
            raise MemberExistsError("User is already a member of this server")

        server = self.db.fetch_one(
            "SELECT * FROM srv_servers WHERE id = ? AND deleted = 0", (server_id,)
        )
        if not server:
            raise ServerNotFoundError("Server not found")

        now = self.manager._get_timestamp()
        member_id = self.manager._generate_id()

        # A membership and its default-role grant are one privilege transition.
        # Database.execute() auto-commits outside an explicit transaction, so a
        # failure on the role INSERT used to leave a member row with no default
        # role (and therefore no baseline permissions). Commit both writes
        # together so a failed grant undoes the membership.
        self.db.begin_transaction()
        try:
            try:
                self.db.execute(
                    """INSERT INTO srv_members (id, server_id, user_id, joined_at, updated_at, inviter_id, is_temporary)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        member_id,
                        server_id,
                        user_id,
                        now,
                        now,
                        inviter_id,
                        1 if temporary else 0,
                    ),
                )
            except Exception as e:
                if "UniqueViolation" in type(e).__name__ or "duplicate key" in str(e):
                    # Race condition: member was added between check and insert
                    self.db.rollback()
                    result = self.get_member(server_id, user_id)
                    if result:
                        return result
                raise

            default_role = self.db.fetch_one(
                "SELECT id FROM srv_roles WHERE server_id = ? AND is_default = 1",
                (server_id,),
            )
            if default_role:
                self.db.execute(
                    """INSERT INTO srv_member_roles (id, member_id, role_id, assigned_at)
                       VALUES (?, ?, ?, ?)""",
                    (self.manager._generate_id(), member_id, default_role["id"], now),
                )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

        self.manager._log_audit(
            server_id, user_id, AuditLogAction.MEMBER_JOIN, "member", user_id
        )

        if self.manager._messaging:
            try:
                channels = self.db.fetch_all(
                    """SELECT conversation_id FROM srv_channels
                       WHERE server_id = ?
                         AND channel_type IN (?, ?)
                         AND deleted = 0""",
                    (
                        server_id,
                        ChannelType.TEXT.value,
                        ChannelType.ANNOUNCEMENT.value,
                    ),
                )
                conv_ids = [
                    ch["conversation_id"] for ch in channels if ch["conversation_id"]
                ]

                if conv_ids:
                    from src.core.messaging.models import ParticipantRole

                    self.manager._messaging.add_participant_to_conversations(
                        user_id, conv_ids, ParticipantRole.MEMBER
                    )
            except Exception as e:
                logger.error(
                    f"Error adding member {user_id} to server conversations: {e}"
                )

        self.manager._invalidate_member_caches(server_id, user_id)
        self.manager.get_servers.invalidate(user_id)

        result = self.get_member(server_id, user_id)
        assert result is not None
        return result

    @cached(ttl=30, prefix="member_data")
    def get_member(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Member]:
        """Get a member by user ID."""
        row = self.db.fetch_one(
            "SELECT * FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server_id, user_id),
        )
        if not row:
            return None
        role_rows = self.db.fetch_all(
            "SELECT role_id FROM srv_member_roles WHERE member_id = ?",
            (row["id"],),
        )
        role_ids = [r["role_id"] for r in role_rows]
        return _row_to_member(row, roles=role_ids)

    def update_member(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        nickname: Optional[str] = None,
        muted: Optional[bool] = None,
        deafened: Optional[bool] = None,
        timeout_until: Optional[int] = None,
        timeout_reason: Optional[str] = None,
    ) -> Member:
        """Update member settings."""
        member = self.get_member(server_id, member_user_id)
        if not member:
            raise MemberNotFoundError("Member not found")

        # Changes applied to ANOTHER member (moderation fields OR a nickname)
        # must respect the same hierarchy rules as kick/ban: the actor must be
        # able to manage the target and the owner can never be targeted. A
        # moderator holding only ``members.manage_nicknames`` must not be able
        # to rename members ranked equal to or above them, so the nickname is
        # part of this gate rather than exempt from it. The system actor
        # (user_id == 0, e.g. AutoMod) is exempt.
        # A nickname change applied to ANOTHER member requires the
        # manage_nicknames permission. Check it before the hierarchy gate so a
        # caller who simply lacks the permission gets a permission error, while
        # a moderator who holds it but is outranked gets the hierarchy error.
        if nickname is not None and user_id != member_user_id:
            self.manager.require_permission(
                user_id, server_id, "members.manage_nicknames"
            )

        # Bound up front so the write-time re-derivation below can reference
        # it from a branch the checker cannot tie to the guard above; the
        # value is only ever consumed on paths that ran that guard.
        owner_id: Optional[int] = None
        moderating_other = (
            user_id != member_user_id
            and user_id != 0
            and any(
                v is not None
                for v in (
                    muted,
                    deafened,
                    timeout_until,
                    timeout_reason,
                    nickname,
                )
            )
        )
        if moderating_other:
            server = self.manager.get_server(server_id, user_id)
            if not server:
                raise PermissionDeniedError(
                    "Not a member of this server", "members.manage_roles"
                )
            owner_id = server.owner_id
            # SECURITY: both ids are authoritative DB values -- owner_id is
            # projected from the srv_servers row, member_user_id from the
            # srv_members row resolved by the API route. Loose ``==`` let a
            # text/float encoded owner id ("5", 5.9) compare unequal to the
            # genuine int target, skipping this "owner is untouchable" rule.
            # Fail closed: only a genuine int attests to identity (type() also
            # rejects bool). A malformed owner/target id cannot prove the
            # target is NOT the owner, so deny the moderation.
            if type(owner_id) is not int or type(member_user_id) is not int:
                raise CannotModifyOwnerError("Cannot verify server owner identity")
            if owner_id == member_user_id:
                raise CannotModifyOwnerError("Cannot moderate the server owner")
            user_roles = self.manager._get_member_role_rows(server_id, user_id)
            target_roles = self.manager._get_member_role_rows(server_id, member_user_id)
            if not can_manage_member(
                user_roles, target_roles, owner_id == user_id, False
            ):
                raise RoleHierarchyError(
                    "Cannot moderate a member with equal or higher role"
                )

        updates = []
        params: List[Any] = []
        changes = {}

        if nickname is not None:
            updates.append("nickname = ?")
            params.append(nickname if nickname else None)
            changes["nickname"] = {"old": member.nickname, "new": nickname}

        if muted is not None:
            self.manager.require_permission(user_id, server_id, "voice.mute_members")
            updates.append("muted = ?")
            params.append(1 if muted else 0)
            changes["muted"] = {"old": member.muted, "new": muted}

        if deafened is not None:
            self.manager.require_permission(user_id, server_id, "voice.deafen_members")
            updates.append("deafened = ?")
            params.append(1 if deafened else 0)
            changes["deafened"] = {"old": member.deafened, "new": deafened}

        if timeout_until is not None or timeout_reason is not None:
            # Timeouts are a moderation action. The system actor (user_id == 0,
            # e.g. AutoMod) is allowed to apply them without an explicit role,
            # but a real user must hold members.manage_roles.
            if user_id != 0:
                self.manager.require_permission(
                    user_id, server_id, "members.manage_roles"
                )

        if timeout_until is not None:
            # require permission check if not self? normally members.manage_roles or similar
            # but for AutoMod we trust the system.
            updates.append("timeout_until = ?")
            params.append(timeout_until)
            changes["timeout_until"] = {
                "old": member.timeout_until,
                "new": timeout_until,
            }

        if timeout_reason is not None:
            updates.append("timeout_reason = ?")
            params.append(timeout_reason)
            changes["timeout_reason"] = {
                "old": member.timeout_reason,
                "new": timeout_reason,
            }

        if updates:
            allowed_columns = {
                "nickname",
                "muted",
                "deafened",
                "timeout_until",
                "timeout_reason",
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
            now = self.manager._get_timestamp()
            set_columns.append("updated_at")
            set_params.append(now)
            set_clause = ", ".join(f"{col} = ?" for col in set_columns)
            query = (
                "UPDATE srv_members SET "
                + set_clause
                + " WHERE server_id = ? AND user_id = ?"
            )
            # SECURITY: every authority verdict above -- the nickname,
            # mute, deafen and timeout permission checks and the
            # owner/hierarchy decision -- was computed BEFORE any
            # transaction/lock. Role changes (``update_role``) take
            # advisory namespaces 142/143 on the same server, so a
            # revocation (or a promotion of the target) can land in the
            # check->write gap and still let a de-authorized actor modify
            # another member. Hold namespace 142 -- the same guard used
            # by ``update_role``/``delete_event``/``update_server`` --
            # across an authoritative re-derivation of each verdict and
            # the write, and fail closed on a revoked grant. SQLite
            # serialises writers with its own write lock.
            is_postgres = getattr(self.db, "type", "") == "postgres"
            if is_postgres:
                self.db.begin_transaction()
                try:
                    self.db.execute(
                        "SELECT pg_advisory_xact_lock(?, ?)",
                        (142, int(server_id) & 0x3FFFFFFF),
                    )
                except Exception:
                    self.db.rollback()
                    raise
            try:
                if not is_postgres:
                    self.db.begin_transaction()
                # Re-derive every verdict that gates a column in this
                # UPDATE, under the held lock, immediately before the
                # write. The early checks remain for clean error ordering.
                if nickname is not None and user_id != member_user_id:
                    self.manager.require_permission(
                        user_id, server_id, "members.manage_nicknames"
                    )
                if muted is not None:
                    self.manager.require_permission(
                        user_id, server_id, "voice.mute_members"
                    )
                if deafened is not None:
                    self.manager.require_permission(
                        user_id, server_id, "voice.deafen_members"
                    )
                if (
                    timeout_until is not None or timeout_reason is not None
                ) and user_id != 0:
                    self.manager.require_permission(
                        user_id, server_id, "members.manage_roles"
                    )
                if moderating_other:
                    # N840 follow-up (member update): the owner/hierarchy
                    # verdict above was computed BEFORE this lock, and unlike
                    # the permission checks it was not re-derived below. A
                    # promotion of the target (or loss of ownership) landing
                    # in the check->write gap still let a lower-ranked actor
                    # time out / mute / deafen / rename a member now at or
                    # above their rank. Re-read the authoritative owner row
                    # and role rows under the held lock and fail closed.
                    fresh_is_owner = owner_id == user_id
                    fresh_owner = None
                    if hasattr(self.db, "fetch_one"):
                        try:
                            candidate = self.db.fetch_one(
                                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                                (server_id,),
                            )
                        except Exception:
                            candidate = None
                        if candidate is not None:
                            try:
                                fresh_owner = candidate["owner_id"]
                            except (TypeError, KeyError, IndexError):
                                fresh_owner = None
                    if fresh_owner is not None:
                        if type(fresh_owner) is not int:
                            raise CannotModifyOwnerError(
                                "Cannot verify server owner identity at write time"
                            )
                        fresh_is_owner = fresh_owner == int(user_id)
                        if fresh_owner == int(member_user_id):
                            raise CannotModifyOwnerError(
                                "Cannot moderate the server owner"
                            )
                    fresh_user_roles = self.manager._get_member_role_rows(
                        server_id, user_id
                    )
                    fresh_target_roles = self.manager._get_member_role_rows(
                        server_id, member_user_id
                    )
                    if not can_manage_member(
                        fresh_user_roles, fresh_target_roles, fresh_is_owner, False
                    ):
                        raise RoleHierarchyError(
                            "Cannot moderate a member with equal or higher role"
                        )
                self.db.execute(query, (*set_params, server_id, member_user_id))
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise
            if user_id != member_user_id:
                self.manager._log_audit(
                    server_id,
                    user_id,
                    AuditLogAction.MEMBER_UPDATE,
                    "member",
                    member_user_id,
                    changes,
                )

        invalidate_pattern(f"member_data:*{member_user_id}*")
        # The per-viewer HTTP roster embeds nickname/roles/timeout/presence, so
        # a member update must evict every cached member-list page; otherwise
        # viewers keep the pre-update roster until its 30s TTL expires.
        invalidate_pattern("server_members_api:*")
        # The core per-viewer roster page (srv_roster:*) is a separate tier and
        # embeds the fields changed above, so evict it for every viewer too.
        self.manager._invalidate_roster_caches(server_id)
        # Timeout (and other member state) feeds permission computation, so the
        # user's cached permission snapshots must be dropped across all tiers.
        self.manager._invalidate_permission_caches(server_id, member_user_id)
        result = self.get_member(server_id, member_user_id)
        assert result is not None
        return result

    def _audit_member_kick_denial(
        self,
        user_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: str,
    ) -> None:
        """Record a refused member kick in the forced DB audit sink.

        The success path writes a MEMBER_KICK row; the 403 refusal used to be
        silent. Only one fixed reason reaches the sink -- never the caller's
        kick reason, a member name or a raw IP -- and a failed audit write
        must never turn the refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_member.kick",
                "member",
                member_user_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit member-kick denial: {exc}")

    def kick_member(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: Optional[str] = None,
    ) -> bool:
        """Kick a member from a server."""
        server = self.manager.get_server(server_id, user_id)
        if not server:
            # Actor is not a member of this server (or server missing) -
            # fail with a permission error instead of dereferencing None.
            raise PermissionDeniedError("Not a member of this server", "members.kick")
        owner_id = server.owner_id
        # SECURITY: fail-closed owner/target id typing, mirroring update_member
        # and the ban/unban gates. A malformed owner or target id could
        # otherwise make the loose ``==`` below evaluate False and skip the
        # "owner is untouchable" rule.
        if type(owner_id) is not int or type(member_user_id) is not int:
            raise CannotModifyOwnerError("Cannot verify server owner identity")
        if owner_id == member_user_id:
            raise CannotModifyOwnerError("Cannot kick the server owner")

        member = self.get_member(server_id, member_user_id)
        if not member:
            raise MemberNotFoundError("Member not found")

        # Require kick permission for non-self kicks
        try:
            self.manager.require_permission(user_id, server_id, "members.kick")
        except Exception:
            # A caller without a server-wide members.kick grant is refused
            # with a 403. The success path writes a MEMBER_KICK row, so the
            # refusal must leave the same forced-DB trail with one fixed
            # reason instead of an invisible 403.
            self._audit_member_kick_denial(
                user_id, member_user_id, "member_kick_denied"
            )
            raise

        user_roles = self.manager._get_member_role_rows(server_id, user_id)
        target_roles = self.manager._get_member_role_rows(server_id, member_user_id)
        if not can_manage_member(user_roles, target_roles, owner_id == user_id, False):
            raise RoleHierarchyError("Cannot kick a member with equal or higher role")

        # SECURITY: the role-grant deletion and the membership deletion used
        # to be separate autocommit writes (SQLite runs with isolation_level=None).
        # A failure after the role grants were deleted left the member in the
        # server with none of their grants -- a half-applied kick. Hold both
        # deletions in ONE transaction so a failed write rolls both back. DB
        # doubles without transaction control keep the legacy autocommit path.
        supports_txn = (
            hasattr(self.db, "begin_transaction")
            and hasattr(self.db, "commit")
            and hasattr(self.db, "rollback")
        )
        if supports_txn:
            self.db.begin_transaction()
        try:
            # N840 follow-up: the owner/hierarchy verdicts above were computed
            # BEFORE this transaction. transfer_ownership / move_role /
            # assign_role are CAS- or advisory-locked on their own but take no
            # lock shared with this sanction, so the actor can lose ownership
            # (or the target gain rank) in the check->write gap. A stale
            # ``owner_id == user_id`` makes can_manage_member return True
            # unconditionally. Re-derive ownership from the authoritative row
            # under the lock and re-assert BOTH owner-untouchable and hierarchy
            # decisions; fail closed on a malformed authoritative row. DB
            # doubles that cannot answer the query keep the pre-lock verdict.
            fresh_is_owner = owner_id == user_id
            fresh_owner = None
            if hasattr(self.db, "fetch_one"):
                try:
                    candidate = self.db.fetch_one(
                        "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                        (server_id,),
                    )
                except Exception:
                    candidate = None
                if candidate is not None:
                    try:
                        fresh_owner = candidate["owner_id"]
                    except (TypeError, KeyError, IndexError):
                        fresh_owner = None
            if fresh_owner is not None:
                if type(fresh_owner) is not int:
                    raise CannotModifyOwnerError(
                        "Cannot verify server owner identity at write time"
                    )
                fresh_is_owner = fresh_owner == int(user_id)
                if fresh_owner == int(member_user_id):
                    raise CannotModifyOwnerError("Cannot kick the server owner")
            fresh_user_roles = self.manager._get_member_role_rows(server_id, user_id)
            fresh_target_roles = self.manager._get_member_role_rows(
                server_id, member_user_id
            )
            if not can_manage_member(
                fresh_user_roles, fresh_target_roles, fresh_is_owner, False
            ):
                raise RoleHierarchyError(
                    "Cannot kick a member with equal or higher role"
                )

            self.db.execute(
                "DELETE FROM srv_member_roles WHERE member_id = ?", (member.id,)
            )
            self.db.execute(
                "DELETE FROM srv_members WHERE server_id = ? AND user_id = ?",
                (server_id, member_user_id),
            )
            if supports_txn:
                self.db.commit()
        except Exception:
            if supports_txn:
                self.db.rollback()
            raise

        # Remove from messaging conversations if messaging module available
        if self.manager._messaging:
            try:
                channels = self.db.fetch_all(
                    "SELECT conversation_id FROM srv_channels WHERE server_id = ? AND deleted = 0",
                    (server_id,),
                )
                conv_ids = [
                    ch["conversation_id"] for ch in channels if ch["conversation_id"]
                ]

                if conv_ids:
                    if hasattr(
                        self.manager._messaging, "remove_participant_from_conversations"
                    ):
                        self.manager._messaging.remove_participant_from_conversations(
                            member_user_id, conv_ids
                        )
            except Exception as e:
                logger.error(
                    f"Error removing kicked member {member_user_id} from server conversations: {e}"
                )

        self.manager._invalidate_member_caches(server_id, member_user_id)
        self.manager._log_audit(
            server_id,
            user_id,
            AuditLogAction.MEMBER_KICK,
            "member",
            member_user_id,
            reason=reason,
        )
        return True

    def purge_temporary_members(self, user_id: SnowflakeID) -> List[SnowflakeID]:
        """Revoke a user's temporary memberships that earned no role.

        A temporary invite grants membership for the session only: when the
        member's last connection closes, the membership is revoked unless
        they were granted a role (any role other than the server's default).
        This is what turns the stored ``temporary`` invite flag into actual
        behavior instead of a silently ignored value (Agent 16 F9).

        Returns the server IDs the membership was revoked from.
        """
        rows = self.db.fetch_all(
            "SELECT id AS member_id, server_id FROM srv_members "
            "WHERE user_id = ? AND is_temporary = 1",
            (user_id,),
        )
        revoked: List[SnowflakeID] = []

        # The "did this member earn a non-default role?" probe used to run one
        # srv_member_roles/srv_roles join per temporary membership (N+1). A
        # disconnect can revoke many at once, so resolve every candidate with
        # bounded set-based IN batches: the query count is now constant in the
        # number of memberships. This is a fresh read of the authoritative
        # tables on every purge (no cache), so a just-assigned role is visible
        # immediately and a purge can never keep a stale "earned" decision.
        member_ids = [row["member_id"] for row in rows or []]
        earned_member_ids: set = set()
        # Pre-image of every probed member's role rows, keyed by member id:
        # [(role_row_id, role_id, assigned_at, assigned_by), ...]. The child
        # delete below necessarily runs before the parent delete (FK order),
        # so a sibling grant landing *between* those two statements makes
        # the parent guard spare the membership after its default-role rows
        # were already removed. Only memberships the parent delete provably
        # removed may lose those rows, so any spared member gets its missing
        # pre-image rows restored (see the restore step below).
        role_row_snapshot: dict = {}
        _BATCH = 500  # stay below SQLite/PostgreSQL bound-parameter limits
        for start in range(0, len(member_ids), _BATCH):
            chunk = member_ids[start : start + _BATCH]
            placeholders = ",".join("?" for _ in chunk)
            earned_rows = self.db.fetch_all(
                "SELECT mr.member_id AS member_id, mr.role_id AS role_id, "
                "r.is_default AS is_default, mr.id AS role_row_id, "
                "mr.assigned_at AS assigned_at, mr.assigned_by AS assigned_by "
                "FROM srv_member_roles mr "
                "JOIN srv_roles r ON r.id = mr.role_id "
                f"WHERE mr.member_id IN ({placeholders})",
                tuple(chunk),
            )
            for earned_row in earned_rows or []:
                try:
                    probed_member_id = int(earned_row["member_id"])
                except (KeyError, IndexError, TypeError, ValueError):
                    continue
                # Earned iff any probed role is non-default. A missing or
                # unparseable is_default fails safe toward earned (keep the
                # membership): the delete guards restate the predicate in
                # SQL regardless, so this only widens the keep set.
                try:
                    raw_is_default = earned_row["is_default"]
                except (KeyError, IndexError, TypeError):
                    raw_is_default = None
                try:
                    is_default = int(raw_is_default)  # type: ignore[arg-type]
                except (TypeError, ValueError):
                    is_default = 0
                if is_default == 0:
                    earned_member_ids.add(probed_member_id)
                # Snapshot only rows we could faithfully re-insert; a row
                # missing its role id cannot be restored and is skipped.
                try:
                    snapshot_role_id = int(earned_row["role_id"])
                except (KeyError, IndexError, TypeError, ValueError):
                    continue
                try:
                    snapshot_row_id = int(earned_row["role_row_id"])
                except (KeyError, IndexError, TypeError, ValueError):
                    snapshot_row_id = None
                try:
                    snapshot_assigned_at = int(earned_row["assigned_at"])
                except (KeyError, IndexError, TypeError, ValueError):
                    snapshot_assigned_at = None
                try:
                    snapshot_assigned_by = int(earned_row["assigned_by"])
                except (KeyError, IndexError, TypeError, ValueError):
                    snapshot_assigned_by = None
                role_row_snapshot.setdefault(probed_member_id, []).append(
                    (
                        snapshot_row_id,
                        snapshot_role_id,
                        snapshot_assigned_at,
                        snapshot_assigned_by,
                    )
                )

        # Classify once, in row order: a role other than the server's default
        # makes the membership permanent (the member contributed/participated).
        # Keeping the original order means the returned server ids and the
        # per-member cache/audit side effects stay byte-for-byte identical.
        revoked_entries = []  # [(member_id, server_id), ...] in row order
        earned_ids = []  # [member_id, ...] in row order
        for row in rows or []:
            member_id = row["member_id"]
            if int(member_id) in earned_member_ids:
                earned_ids.append(member_id)
            else:
                revoked_entries.append((member_id, row["server_id"]))

        # Collapse the per-member writes into bounded set-based IN batches so
        # the statement count (and autocommit round trips) is constant in the
        # number of memberships instead of 2N. `_BATCH` already caps the read
        # probe above, so every placeholder count stays under the same limit.
        # Deletes are keyed on the authoritative member ids just read (no
        # cache), so a just-assigned role is visible and an earned membership
        # is never revoked.
        #
        # Sibling-grant guard: the earned-role probe above is only a hint.
        # Another node (or a concurrent request on this one) can grant the
        # temporary member a non-default role AFTER that probe but BEFORE
        # the batched deletes below: without restating the guard, the child
        # delete removed the member's role rows and the parent delete then
        # revoked a membership that had just earned permanence. Both
        # DELETEs therefore restate the snapshot predicates -- the row is
        # still this user's temporary membership and still carries no
        # non-default role -- at delete time, so a sibling grant landing
        # after the probe spares the membership and its roles outright. A
        # grant landing between the child and parent deletes spares the
        # membership at the parent but after the child already removed its
        # pre-existing role rows; the restore step below re-inserts those
        # snapshot rows for exactly the spared memberships. The parent
        # delete REPORTs the ids it actually removed (RETURNING); only
        # those are audited/reported as revoked below.
        revoked_ids = [member_id for member_id, _server_id in revoked_entries]
        deleted_member_ids: Optional[set] = None
        # A disconnect can revoke many temporary memberships at once.  Buffer
        # the per-revocation audit writes for the whole operation; the bounded
        # buffer flushes on exit (also on error) so no audit row is lost.
        #
        # The earned-flag flips, the guarded child/parent deletes and the
        # spared-member restore below are ONE logical revocation: hold them
        # in a single transaction (mirroring kick_member) so a failed chunk
        # rolls the whole purge back instead of stranding half-revoked
        # memberships, and so a sibling writer on another connection is
        # serialized against the guarded deletes. DB doubles without
        # transaction control keep the legacy autocommit path, where the
        # statement-level guards and the restore still apply.
        with self.manager._buffered_audit():
            supports_txn = (
                hasattr(self.db, "begin_transaction")
                and hasattr(self.db, "commit")
                and hasattr(self.db, "rollback")
            )
            if supports_txn:
                self.db.begin_transaction()
            try:
                for start in range(0, len(earned_ids), _BATCH):
                    chunk = earned_ids[start : start + _BATCH]
                    placeholders = ",".join("?" for _ in chunk)
                    self.db.execute(
                        "UPDATE srv_members SET is_temporary = 0 "
                        f"WHERE id IN ({placeholders})",
                        tuple(chunk),
                    )
                for start in range(0, len(revoked_ids), _BATCH):
                    chunk = revoked_ids[start : start + _BATCH]
                    placeholders = ",".join("?" for _ in chunk)
                    # srv_member_roles must go before srv_members (FK). Both
                    # statements are idempotent and scoped to this user's own
                    # temporary memberships, so a second worker sweeping the
                    # same rows simply affects zero rows -- multi-node safe.
                    # Each delete restates the earned-role guard (see above):
                    # a sibling grant landing after the probe makes the
                    # NOT EXISTS false at delete time and spares the row.
                    self.db.execute(
                        "DELETE FROM srv_member_roles "
                        f"WHERE member_id IN ({placeholders}) "
                        "AND member_id IN (SELECT id FROM srv_members "
                        "WHERE user_id = ? AND is_temporary = 1) "
                        "AND NOT EXISTS (SELECT 1 FROM srv_member_roles earned "
                        "JOIN srv_roles er ON er.id = earned.role_id "
                        "WHERE earned.member_id = srv_member_roles.member_id "
                        "AND er.is_default = 0)",
                        tuple(chunk) + (user_id,),
                    )
                    cursor = self.db.execute(
                        f"DELETE FROM srv_members WHERE id IN ({placeholders}) "
                        "AND user_id = ? AND is_temporary = 1 "
                        "AND NOT EXISTS (SELECT 1 FROM srv_member_roles earned "
                        "JOIN srv_roles er ON er.id = earned.role_id "
                        "WHERE earned.member_id = srv_members.id "
                        "AND er.is_default = 0) RETURNING id",
                        tuple(chunk) + (user_id,),
                    )
                    # Record exactly which rows this delete removed. When
                    # the driver cannot surface RETURNING rows, fall back
                    # to the probe-time classification (deleted_member_ids
                    # stays None) rather than failing the purge.
                    returned_rows = None
                    try:
                        returned_rows = cursor.fetchall()
                    except Exception:
                        returned_rows = None
                    finally:
                        close = getattr(cursor, "close", None)
                        if callable(close):
                            try:
                                close()
                            except Exception:
                                pass
                    if returned_rows is not None:
                        if deleted_member_ids is None:
                            deleted_member_ids = set()
                        for returned_row in returned_rows or []:
                            try:
                                raw_id = (
                                    returned_row["id"]
                                    if hasattr(returned_row, "keys")
                                    else returned_row[0]
                                )
                                deleted_member_ids.add(int(raw_id))
                            except (KeyError, IndexError, TypeError, ValueError):
                                continue
                    else:
                        # RETURNING unavailable on this chunk: discard any
                        # partial accounting and fall back to reporting the
                        # probe-time classification for the whole purge.
                        deleted_member_ids = None
                # Restore pre-purge role rows for memberships the parent
                # guard spared. A sibling grant landing after the child
                # delete but before the parent delete leaves the membership
                # alive (parent guard) while its default-role rows are
                # already gone (child delete ran before the grant existed);
                # re-insert any snapshot rows now missing, leaving the
                # sibling's own grant untouched. Insert-if-missing keeps
                # this a no-op when the child delete itself was guarded.
                if deleted_member_ids is not None:
                    for spared_member_id, _srv in revoked_entries:
                        spared_key = int(spared_member_id)
                        if spared_key in deleted_member_ids:
                            continue
                        for (
                            snap_row_id,
                            snap_role_id,
                            snap_assigned_at,
                            snap_assigned_by,
                        ) in role_row_snapshot.get(spared_key, []):
                            try:
                                self.db.execute(
                                    "INSERT INTO srv_member_roles "
                                    "(id, member_id, role_id, assigned_at, assigned_by) "
                                    "SELECT ?, ?, ?, ?, ? "
                                    "WHERE NOT EXISTS (SELECT 1 FROM srv_member_roles "
                                    "WHERE member_id = ? AND role_id = ?)",
                                    (
                                        snap_row_id
                                        if snap_row_id is not None
                                        else self.manager._generate_id(),
                                        spared_key,
                                        snap_role_id,
                                        snap_assigned_at
                                        if snap_assigned_at is not None
                                        else self.manager._get_timestamp(),
                                        snap_assigned_by,
                                        spared_key,
                                        snap_role_id,
                                    ),
                                )
                            except Exception:
                                # Best effort per row: a role since deleted
                                # (or a since-removed member) must not fail
                                # the whole purge or resurrect anything.
                                continue
                if supports_txn:
                    self.db.commit()
            except Exception:
                if supports_txn:
                    try:
                        self.db.rollback()
                    except Exception:
                        pass
                raise
            finally:
                # Fail closed: retire every revoked member's cached channel
                # verdicts even if a batched write failed part-way, so a role
                # deleted in an earlier chunk can never keep granting access
                # from cache. Cache invalidation is idempotent for the no-op
                # case (rows untouched because the write never reached them).
                for _member_id, server_id in revoked_entries:
                    self.manager._invalidate_member_caches(server_id, user_id)

            # Report (and audit) only memberships the guarded parent delete
            # provably removed. A membership spared because a sibling grant
            # landed after the probe is not a revocation: auditing
            # MEMBER_LEAVE for a still-live member would fabricate a leave
            # that never happened. When RETURNING was unavailable the
            # probe-time classification stands (deleted_member_ids is None).
            entries_to_report = revoked_entries
            if deleted_member_ids is not None:
                entries_to_report = [
                    entry
                    for entry in revoked_entries
                    if int(entry[0]) in deleted_member_ids
                ]
            for _member_id, server_id in entries_to_report:
                self.manager._log_audit(
                    server_id,
                    user_id,
                    AuditLogAction.MEMBER_LEAVE,
                    "member",
                    user_id,
                )
                revoked.append(server_id)

        if revoked:
            logger.info(
                f"Revoked {len(revoked)} temporary membership(s) for user {user_id}"
            )
        return revoked
