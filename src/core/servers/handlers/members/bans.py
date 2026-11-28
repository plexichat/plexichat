"""Server bans: ban, unban and listing."""

from typing import Any, List, Optional

from src.core.base import SnowflakeID
from ...models import AuditLogAction, Ban
from ...exceptions import (
    BanExistsError,
    BanNotFoundError,
    BanPurgeNotSupportedError,
    CannotModifyOwnerError,
    PermissionDeniedError,
    RoleHierarchyError,
)
from ...permission_utils import can_manage_member
from ...manager.converters import _row_to_ban
from src.utils.encryption import encrypt_data
import utils.logger as logger
from src.core.security.hardening import bounded_int

# GET /{server_id}/bans used to run ``SELECT * FROM srv_bans WHERE server_id = ?``
# with no LIMIT, loading every ban row (the table grows by one row per ban)
# and serializing all of them plus a bulk user lookup over every banned id.
# The listing route supplies capped limit/offset; limit=None keeps the
# unbounded read for internal callers.
MAX_SERVER_BANS_PAGE = 200
MAX_SERVER_BANS_OFFSET = 1_000_000


class MemberBanMixin:
    """The ban list and the two operations that change it."""

    manager: Any
    db: Any

    def get_member(self, server_id: SnowflakeID, user_id: SnowflakeID) -> Any:
        """Provided by :class:`MemberCrudMixin` on the composed handler."""
        raise NotImplementedError

    def _audit_member_ban_denial(
        self,
        user_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: str,
    ) -> None:
        """Record a refused member ban in the forced DB audit sink.

        The success path writes a MEMBER_BAN row; the 403 refusal used to be
        silent. Only one fixed reason reaches the sink -- never the caller's
        ban reason, a member name or a raw IP -- and a failed audit write
        must never turn the refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_member.ban",
                "member",
                member_user_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit member-ban denial: {exc}")

    def ban_member(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: Optional[str] = None,
        delete_message_days: int = 0,
    ) -> Ban:
        """Ban a user from a server."""
        server = self.manager.get_server(server_id, user_id)
        if not server:
            # Actor is not a member of this server (or server missing) -
            # fail with a permission error instead of dereferencing None.
            raise PermissionDeniedError("Not a member of this server", "members.ban")
        if delete_message_days:
            raise BanPurgeNotSupportedError(
                "delete_message_days (message purge on ban) is not supported; pass 0"
            )
        owner_id = server.owner_id
        # SECURITY: both ids are authoritative DB values -- owner_id is projected
        # from the srv_servers row, member_user_id is the target resolved by the
        # API route. Loose ``==`` let a text/float encoded owner id ("5", 5.9)
        # compare unequal to the genuine int target, skipping this "owner is
        # untouchable" rule and letting a moderator ban the server owner.
        # Fail closed: only a genuine int attests to identity (type() also
        # rejects bool). A malformed owner/target id cannot prove the target is
        # NOT the owner, so deny the ban rather than granting the bypass.
        if type(owner_id) is not int or type(member_user_id) is not int:
            raise CannotModifyOwnerError("Cannot verify server owner identity")
        if owner_id == member_user_id:
            raise CannotModifyOwnerError("Cannot ban the server owner")

        # Require ban permission
        try:
            self.manager.require_permission(user_id, server_id, "members.ban")
        except Exception:
            # A caller without a server-wide members.ban grant is refused
            # with a 403. The success path writes a MEMBER_BAN row, so the
            # refusal must leave the same forced-DB trail with one fixed
            # reason instead of an invisible 403.
            self._audit_member_ban_denial(user_id, member_user_id, "member_ban_denied")
            raise

        existing = self.db.fetch_one(
            "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?",
            (server_id, member_user_id),
        )
        if existing:
            raise BanExistsError("User is already banned")

        member = self.get_member(server_id, member_user_id)
        if member:
            user_roles = self.manager._get_member_role_rows(server_id, user_id)
            target_roles = self.manager._get_member_role_rows(server_id, member_user_id)
            if not can_manage_member(
                user_roles, target_roles, server.owner_id == user_id, False
            ):
                raise RoleHierarchyError(
                    "Cannot ban a member with equal or higher role"
                )
        # SECURITY: the membership deletions and the srv_bans INSERT used to
        # be separate autocommit writes (SQLite runs with isolation_level=None).
        # A failure after the deletions committed removed the member (and their
        # role grants) without recording the ban, so a user who should be
        # sanctioned could rejoin the server immediately -- a ban that never
        # took effect. Hold the whole sanction in ONE transaction so a failed
        # write rolls every mutation back. DB doubles without transaction
        # control keep the legacy autocommit behaviour.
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
            # ``server.owner_id == user_id`` makes can_manage_member return
            # True unconditionally. Re-derive ownership from the authoritative
            # row under the lock and re-assert BOTH owner-untouchable and
            # hierarchy decisions; fail closed on a malformed authoritative
            # row. DB doubles that cannot answer the query keep the pre-lock
            # verdict (the only one they can provide).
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
                    raise CannotModifyOwnerError("Cannot ban the server owner")

            if member:
                # Re-assert the rank verdict against the authoritative rows
                # under the lock; the pre-lock snapshot may be stale.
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
                        "Cannot ban a member with equal or higher role"
                    )
            if member:
                self.db.execute(
                    "DELETE FROM srv_member_roles WHERE member_id = ?", (member.id,)
                )
                self.db.execute(
                    "DELETE FROM srv_members WHERE server_id = ? AND user_id = ?",
                    (server_id, member_user_id),
                )

            # Ban must mirror kick/leave: drop the banned user from every
            # server-channel conversation. Joining a server seeds a direct
            # participant row per channel, and the messaging membership oracle
            # short-circuits on that row without re-checking server membership.
            # Without this cleanup a banned member keeps editing/deleting (and,
            # for a channel creator/OWNER participant, deleting other users'
            # messages) inside a server they can no longer access. Removing the
            # participant also invalidates the messaging participant cache.
            if self.manager._messaging:
                try:
                    channels = self.db.fetch_all(
                        "SELECT conversation_id FROM srv_channels WHERE server_id = ? AND deleted = 0",
                        (server_id,),
                    )
                    conv_ids = [
                        ch["conversation_id"]
                        for ch in channels
                        if ch["conversation_id"]
                    ]
                    if conv_ids and hasattr(
                        self.manager._messaging, "remove_participant_from_conversations"
                    ):
                        self.manager._messaging.remove_participant_from_conversations(
                            member_user_id, conv_ids
                        )
                except Exception as e:
                    logger.error(
                        f"Error removing banned member {member_user_id} from server conversations: {e}"
                    )

            self.manager._invalidate_member_caches(server_id, member_user_id)

            now = self.manager._get_timestamp()
            ban_id = self.manager._generate_id()
            self.db.execute(
                "INSERT INTO srv_bans (id, server_id, user_id, banned_by, reason, reason_encrypted, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    ban_id,
                    server_id,
                    member_user_id,
                    user_id,
                    reason,
                    encrypt_data(reason, context=f"ban:{ban_id}") if reason else None,
                    now,
                ),
            )
            self.manager._log_audit(
                server_id,
                user_id,
                AuditLogAction.MEMBER_BAN,
                "member",
                member_user_id,
                reason=reason,
            )
            if supports_txn:
                self.db.commit()
        except Exception:
            if supports_txn:
                self.db.rollback()
            raise

        return Ban(
            id=ban_id,
            server_id=server_id,
            user_id=member_user_id,
            banned_by=user_id,
            reason=reason,
            created_at=now,
        )

    def unban_member(
        self, user_id: SnowflakeID, server_id: SnowflakeID, banned_user_id: SnowflakeID
    ) -> bool:
        """Unban a user from a server."""
        self.manager.require_permission(user_id, server_id, "members.ban")

        server = self.manager.get_server(server_id, user_id)
        owner_id = server.owner_id if server is not None else None
        # SECURITY: fail-closed owner/target id typing, mirroring ban_member.
        # A malformed owner or banned-user id could otherwise make the loose
        # ``==`` below evaluate False and skip the "owner is untouchable" rule.
        if server is not None and type(owner_id) is not int:
            raise CannotModifyOwnerError("Cannot verify server owner identity")
        if type(banned_user_id) is not int:
            raise CannotModifyOwnerError("Cannot verify target identity")
        is_owner = server is not None and owner_id == user_id
        target_is_owner = server is not None and owner_id == banned_user_id

        # The owner can never be banned; guard against it regardless.
        if target_is_owner:
            raise CannotModifyOwnerError("Cannot unban the server owner")

        # Apply the same role-hierarchy rules as ban/kick. The banned user may
        # no longer be a member (their rows are removed on ban), in which case
        # target_roles is empty and any permitted moderator may unban them.
        user_roles = self.manager._get_member_role_rows(server_id, user_id)
        target_roles = self.manager._get_member_role_rows(server_id, banned_user_id)
        if not can_manage_member(user_roles, target_roles, is_owner, target_is_owner):
            raise RoleHierarchyError("Cannot unban a member with equal or higher role")

        existing = self.db.fetch_one(
            "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?",
            (server_id, banned_user_id),
        )
        if not existing:
            raise BanNotFoundError("User is not banned from this server")

        self.db.execute(
            "DELETE FROM srv_bans WHERE server_id = ? AND user_id = ?",
            (server_id, banned_user_id),
        )
        self.manager._log_audit(
            server_id, user_id, AuditLogAction.MEMBER_UNBAN, "member", banned_user_id
        )
        return True

    def get_bans(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[Ban]:
        """Return one bounded page of a server's bans."""
        # Viewing the ban list is a ban-management action. Allow anyone who can
        # ban members, or any actor explicitly granted the dedicated bans.view
        # permission. (bans.view is part of SERVER_PERMISSIONS so owners and
        # administrators implicitly satisfy it via the all-true permission set.)
        if not (
            self.manager.has_permission(user_id, server_id, "members.ban")
            or self.manager.has_permission(user_id, server_id, "bans.view")
        ):
            raise PermissionDeniedError(
                "Missing required permission: members.ban or bans.view",
                "members.ban",
            )
        # Reject oversized bounds before any DB read so a page request cannot
        # turn into an unbounded scan/enrichment pass. The offset cap applies
        # independently of limit; ``None`` keeps the full-list read used by
        # internal callers working as before.
        if limit is not None:
            safe_limit = bounded_int(
                limit,
                "limit",
                minimum=1,
                maximum=MAX_SERVER_BANS_PAGE,
                default=MAX_SERVER_BANS_PAGE,
            )
        else:
            safe_limit = None
        safe_offset = bounded_int(
            offset,
            "offset",
            minimum=0,
            maximum=MAX_SERVER_BANS_OFFSET,
            default=0,
        )

        query = "SELECT * FROM srv_bans WHERE server_id = ?"
        params: tuple = (server_id,)
        if safe_limit is not None:
            query += " ORDER BY user_id LIMIT ? OFFSET ?"
            params = (server_id, safe_limit, safe_offset)
        rows = self.db.fetch_all(query, params)
        return [_row_to_ban(row) for row in rows]
