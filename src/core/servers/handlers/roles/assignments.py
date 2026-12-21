"""Member-role assignments, including the self-service whitelist path."""

import json
from typing import Any, Dict, List, Optional

import utils.logger as logger

from src.core.base import SnowflakeID
from src.core.security.hardening import HardeningViolation, parse_id

from ...channel_access_cache import get_channel_access_cache
from ...models import Role, AuditLogAction
from ...manager.converters import _row_to_role
from ...exceptions import (
    RoleNotFoundError,
    RoleHierarchyError,
    DefaultRoleError,
    MemberNotFoundError,
    PermissionDeniedError,
    InvalidPermissionKeyError,
)
from ...permission_utils import (
    can_manage_role,
    can_manage_member,
    has_permission,
    validate_permission_dict,
    check_permissions_grantable,
)
from .protocol import RoleHandlerProtocol


class RoleAssignmentMixin(RoleHandlerProtocol):
    def _audit_role_remove_denial(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: str,
    ) -> None:
        """Record a refused member-role removal in the forced DB audit sink.

        A successful removal writes a ``MEMBER_ROLE_REMOVE`` row; the 403
        refusal used to be silent. Emit exactly one failed row with a single
        fixed reason -- never a permission name, role id/payload, member name
        or raw client IP -- and never let a failed audit write turn the refusal
        into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_role.remove",
                "member",
                member_user_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit server role-remove denial: {exc}")

    def _audit_role_assign_denial(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        reason: str,
    ) -> None:
        """Record a refused server-role assignment in the forced DB audit sink.

        A successful assignment writes a ``MEMBER_ROLE_ADD`` row; the 403
        refusal used to be silent. Emit exactly one failed row with a single
        fixed reason -- never a permission name, role id/payload, member name
        or raw client IP -- and never let a failed audit write turn the refusal
        into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_role.assign",
                "member",
                member_user_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit server role-assign denial: {exc}")

    def _guard_member_target(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
    ) -> None:
        """Refuse role edits on members the actor cannot manage.

        ``assign_role`` / ``remove_role`` historically checked only the
        position of the *role* being changed (``can_manage_role``) and never
        the rank of the *member* whose roles were being edited. That let a
        holder of ``members.manage_roles`` strip or attach roles on a member
        outranking them -- and on the server owner -- whenever the role itself
        sat below the actor's highest role. Every other member-target operation
        (kick/ban/update, channel overrides, voice moderation) already applies
        ``can_manage_member``; this mirrors that rule. Self-service changes are
        left allowed.
        """
        # Self-service role changes (adding/removing a role on yourself) are
        # legitimate; the hierarchy rule only governs changes to other members.
        if int(user_id) == int(member_user_id):
            return

        server = self.manager.get_server(server_id, user_id)
        owner_id = server.owner_id if server is not None else None
        # SECURITY: both ids here are DB-sourced -- owner_id is projected from
        # the srv_servers row, member_user_id from the srv_members row resolved
        # by the API route. Loose ``==`` let a text/float encoded owner id
        # ("5", 5.9) compare unequal to the genuine int 5, so target_is_owner
        # was False and a moderator could edit the server owner's roles.
        # Fail closed: a genuine int attests to identity (type() also rejects
        # bool). A malformed owner row or target id cannot prove the target is
        # NOT the owner, so deny the edit rather than granting the hierarchy
        # bypass.
        if server is not None and type(owner_id) is not int:
            raise RoleHierarchyError("Cannot manage roles: malformed server owner row")
        if type(member_user_id) is not int:
            raise RoleHierarchyError("Cannot manage roles: malformed member id row")
        is_owner = server is not None and owner_id == int(user_id)
        target_is_owner = server is not None and owner_id == member_user_id
        if target_is_owner:
            raise RoleHierarchyError("Cannot manage the roles of the server owner")

        user_roles = self.manager._get_member_role_rows(server_id, user_id)
        target_roles = self.manager._get_member_role_rows(server_id, member_user_id)
        if not can_manage_member(user_roles, target_roles, is_owner, target_is_owner):
            raise RoleHierarchyError(
                "Cannot manage the roles of a member at or above your own rank"
            )

    def get_member_roles(
        self, server_id: SnowflakeID, member_user_id: SnowflakeID
    ) -> List[Role]:
        """Get all roles assigned to a member."""
        member = self.manager.get_member(server_id, member_user_id)
        if not member:
            return []

        rows = self.db.fetch_all(
            """SELECT r.* FROM srv_roles r
               INNER JOIN srv_member_roles mr ON r.id = mr.role_id
               WHERE mr.member_id = ? AND r.deleted = 0
               ORDER BY r.position DESC""",
            (member.id,),
        )
        return [_row_to_role(row) for row in rows]

    def _invalidate_member_role_change_caches(
        self, server_id: SnowflakeID, member_user_id: SnowflakeID
    ) -> None:
        """Retire every member/roster snapshot after a core role change.

        Assigning or removing a role rewrites ``srv_member_roles`` for one
        member. The core ``member_data:*`` snapshot and the ``srv_roster`` page
        were dropped inline, but the HTTP roster response
        (``server_members_api``, 30s TTL) is a *separate* per-viewer tier filled
        from ``get_members``. Core-only callers -- onboarding whitelist grants,
        bots and admin automation -- never traverse the HTTP route's
        ``_invalidate_member_list_cache``, so a viewer kept the pre-change role
        ids for the whole TTL. Sibling member writes (``update_member``), the
        role-wide invalidation funnel, channel overrides and membership
        revocation all evict this namespace; a role assignment must not be the
        exception. This is a conservative eviction, never a grant: a miss
        simply recomputes from the authoritative tables (fail closed).
        """
        from src.core.database import invalidate_pattern

        invalidate_pattern("server_members_api:*")
        invalidate_pattern(f"member_data:*{member_user_id}*")
        self.manager._invalidate_roster_caches(server_id)

    def assign_role(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        role_id: SnowflakeID,
    ) -> bool:
        """Assign a role to a member."""
        try:
            self.manager.require_permission(user_id, server_id, "members.manage_roles")
        except Exception:
            self._audit_role_assign_denial(
                user_id, server_id, member_user_id, "role_assign_denied"
            )
            raise
        role = self.get_role(role_id, user_id)
        if not role or role.server_id != server_id:
            raise RoleNotFoundError("Role not found")

        member = self.manager.get_member(server_id, member_user_id)
        if not member:
            raise MemberNotFoundError("Member not found")

        # The role-position check below is not enough on its own: changing a
        # member's roles is a member-target action and must respect that
        # member's rank (and never target the owner).
        self._guard_member_target(user_id, server_id, member_user_id)

        user_roles = self.manager._get_member_role_rows(server_id, user_id)
        server = self.manager.get_server(server_id, user_id)
        is_owner = server is not None and server.owner_id == user_id

        if not can_manage_role(user_roles, {"position": role.position}, is_owner):
            raise RoleHierarchyError(
                "Cannot assign a role at or above your highest role"
            )

        # Attaching a role grants its permissions to the target, so the editor
        # must possess every permission the role carries (incl. administrator).
        role_permissions = role.permissions or {}
        validate_permission_dict(role_permissions)
        editor_perms = self.get_permissions(user_id, server_id)
        try:
            check_permissions_grantable(editor_perms, role_permissions)
        except Exception:
            self._audit_role_assign_denial(
                user_id, server_id, member_user_id, "role_assign_denied"
            )
            raise

        existing = self.db.fetch_one(
            "SELECT 1 FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
            (member.id, role_id),
        )
        if existing:
            return True

        # Attaching a role grants ``events.manage``/``server.manage`` (and
        # others) to the target. Take the same advisory locks as those gated
        # writes, keyed by the same server_id, in the fixed 142 -> 143 order so
        # a re-check + write cannot race this grant.
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(server_id) & 0x3FFFFFFF),
                )
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self.db.rollback()
                raise
        try:
            if not is_postgres:
                self.db.begin_transaction()

            # SECURITY: the ``members.manage_roles`` verdict above was resolved
            # BEFORE this transaction acquired the shared 142 -> 143 advisory
            # locks. A peer ``update_role`` (serialized on those same locks)
            # can revoke it in that gap, yet the re-derivations below only
            # cover the role/member hierarchy and the grantability ceiling --
            # not the capability itself. Re-check it under the held lock and
            # fail closed before the privileged grant.
            self.manager.require_permission(user_id, server_id, "members.manage_roles")

            # The grantability check above ran against a snapshot read before
            # this transaction. ``update_role`` takes these same 142 -> 143
            # locks, so a concurrent privileged edit can widen the role's
            # payload in that window and the stale decision would otherwise
            # attach a role the editor is not allowed to hand out (including
            # one carrying ``administrator``). Re-read the authoritative row
            # under the lock and re-run validation + grantability before the
            # write. Fail closed on a missing/malformed row: neither helper
            # treats ``None`` as a grant, so an explicit refusal is required.
            fresh_row = self.db.fetch_one(
                "SELECT permissions FROM srv_roles WHERE id = ? AND deleted = 0",
                (role_id,),
            )
            if not fresh_row:
                raise RoleNotFoundError("Role not found")
            fresh_permissions = fresh_row["permissions"]
            if isinstance(fresh_permissions, str):
                try:
                    fresh_permissions = json.loads(fresh_permissions)
                except (TypeError, ValueError):
                    raise InvalidPermissionKeyError("Role permissions are unreadable")
            if not isinstance(fresh_permissions, dict):
                raise InvalidPermissionKeyError("Role permissions are unreadable")
            validate_permission_dict(fresh_permissions)
            check_permissions_grantable(
                self.get_permissions(user_id, server_id), fresh_permissions
            )

            # The rank checks above (``can_manage_role`` and
            # ``_guard_member_target``) ran against that same pre-lock snapshot.
            # ``move_role`` is CAS-guarded on its own but deliberately does NOT
            # take these 142 -> 143 advisory locks, so an owner can promote this
            # role -- or the grantee -- in the gap. Without re-reading the
            # authoritative hierarchy here, the stale "you outrank this role"
            # decision attaches a role now at/above the editor's own rank and
            # lifts the grantee over the editor: the exact escalation the rank
            # gate exists to prevent. Re-assert both decisions under the lock
            # and fail closed if either no longer holds.
            fresh_position = self.db.fetch_one(
                "SELECT position FROM srv_roles WHERE id = ? AND deleted = 0",
                (role_id,),
            )
            if not fresh_position:
                raise RoleNotFoundError("Role not found")
            # N840 follow-up: ``is_owner`` above was captured before these
            # locks were taken. ``transfer_ownership`` is CAS-guarded but does
            # NOT take the 142 -> 143 advisory locks, so the actor can lose
            # ownership in the check->write gap and the pre-lock verdict goes
            # stale. Re-derive ownership from the authoritative row under the
            # lock; a stale ``is_owner=True`` makes can_manage_role return True
            # unconditionally and would let a now-former owner attach a role
            # at/above their (now lower) rank. Fail closed on a missing or
            # malformed owner row -- neither proves the actor is still owner.
            fresh_owner = self.db.fetch_one(
                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                (server_id,),
            )
            if not fresh_owner:
                raise RoleHierarchyError(
                    "Cannot manage roles: server not found at write time"
                )
            fresh_owner_id = fresh_owner["owner_id"]
            if type(fresh_owner_id) is not int:
                raise RoleHierarchyError(
                    "Cannot manage roles: malformed server owner row"
                )
            fresh_is_owner = fresh_owner_id == int(user_id)
            current_user_roles = self.manager._get_member_role_rows(server_id, user_id)
            if not can_manage_role(
                current_user_roles,
                {"position": fresh_position["position"]},
                fresh_is_owner,
            ):
                raise RoleHierarchyError(
                    "Cannot assign a role at or above your highest role"
                )
            self._guard_member_target(user_id, server_id, member_user_id)

            now = self.manager._get_timestamp()
            self.db.execute(
                """INSERT INTO srv_member_roles (id, member_id, role_id, assigned_at, assigned_by)
                   VALUES (?, ?, ?, ?, ?)""",
                (self.manager._generate_id(), member.id, role_id, now, user_id),
            )

            # Invalidate caches
            from src.core.database import invalidate_pattern

            self.manager._cache_invalidate(self.manager._permission_cache_prefix)
            invalidate_pattern(f"perms:{member_user_id}:{server_id}:*")
            invalidate_pattern("has_perm:*")
            # Retire the target member's cached channel-view decisions; a newly
            # assigned role can immediately widen (and later revoke) access.
            get_channel_access_cache().bump(server_id, member_user_id)
            # Fail-closed eviction of the member/roster snapshots at the
            # mutation boundary (core callers bypass the HTTP helper).
            self._invalidate_member_role_change_caches(server_id, member_user_id)

            self.manager._log_audit(
                server_id,
                user_id,
                AuditLogAction.MEMBER_ROLE_ADD,
                "member",
                member_user_id,
                {"role_id": role_id},
            )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return True

    def remove_role(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        member_user_id: SnowflakeID,
        role_id: SnowflakeID,
    ) -> bool:
        """Remove a role from a member."""
        try:
            self.manager.require_permission(user_id, server_id, "members.manage_roles")
        except Exception:
            self._audit_role_remove_denial(
                user_id, server_id, member_user_id, "role_remove_denied"
            )
            raise
        role = self.get_role(role_id, user_id)
        if not role or role.server_id != server_id:
            raise RoleNotFoundError("Role not found")

        if role.is_default:
            raise DefaultRoleError("Cannot remove the default role")

        member = self.manager.get_member(server_id, member_user_id)
        if not member:
            raise MemberNotFoundError("Member not found")

        # The role-position check below is not enough on its own: changing a
        # member's roles is a member-target action and must respect that
        # member's rank (and never target the owner).
        self._guard_member_target(user_id, server_id, member_user_id)

        user_roles = self.manager._get_member_role_rows(server_id, user_id)
        server = self.manager.get_server(server_id, user_id)
        is_owner = server is not None and server.owner_id == user_id

        if not can_manage_role(user_roles, {"position": role.position}, is_owner):
            raise RoleHierarchyError(
                "Cannot remove a role at or above your highest role"
            )

        # Removing a role revokes its bits for the target, so it must serialize
        # with the same gated writes as ``assign_role`` (fixed 142 -> 143 order).
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(server_id) & 0x3FFFFFFF),
                )
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self.db.rollback()
                raise
        try:
            if not is_postgres:
                self.db.begin_transaction()

            # SECURITY: the ``members.manage_roles`` verdict above was resolved
            # BEFORE this transaction acquired the shared 142 -> 143 advisory
            # locks. A peer ``update_role`` (serialized on those same locks)
            # can revoke it in that gap, yet the re-derivations below only
            # cover the role/member hierarchy and ownership -- not the
            # capability itself. Re-check it under the held lock and fail
            # closed before the privileged revoke.
            self.manager.require_permission(user_id, server_id, "members.manage_roles")

            # N840 follow-up: ``is_owner`` and the ``_guard_member_target``
            # verdict above were captured BEFORE these 142 -> 143 advisory
            # locks were taken. ``transfer_ownership`` is CAS-guarded but
            # deliberately does NOT take these locks, so the actor can lose
            # ownership in the check->write gap and the pre-lock verdict goes
            # stale. A stale ``is_owner=True`` makes ``can_manage_role`` and
            # ``can_manage_member`` return True unconditionally, letting a
            # now-former owner strip a role at/above their (now lower) rank.
            # Re-derive owner and role position from the authoritative rows
            # under the lock and re-assert BOTH hierarchy decisions, failing
            # closed on a missing or malformed row.
            fresh_role_row = self.db.fetch_one(
                "SELECT position FROM srv_roles WHERE id = ? AND deleted = 0",
                (role_id,),
            )
            if not fresh_role_row:
                raise RoleNotFoundError("Role not found")
            fresh_owner = self.db.fetch_one(
                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                (server_id,),
            )
            if not fresh_owner:
                raise RoleHierarchyError(
                    "Cannot remove role: server not found at write time"
                )
            fresh_owner_id = fresh_owner["owner_id"]
            if type(fresh_owner_id) is not int:
                raise RoleHierarchyError(
                    "Cannot remove role: malformed server owner row"
                )
            fresh_is_owner = fresh_owner_id == int(user_id)
            fresh_user_roles = self.manager._get_member_role_rows(server_id, user_id)
            if not can_manage_role(
                fresh_user_roles,
                {"position": fresh_role_row["position"]},
                fresh_is_owner,
            ):
                raise RoleHierarchyError(
                    "Cannot remove a role at or above your highest role"
                )
            fresh_target_is_owner = fresh_owner_id == int(member_user_id)
            if fresh_target_is_owner:
                raise RoleHierarchyError("Cannot manage the roles of the server owner")
            fresh_target_roles = self.manager._get_member_role_rows(
                server_id, member_user_id
            )
            if not can_manage_member(
                fresh_user_roles,
                fresh_target_roles,
                fresh_is_owner,
                fresh_target_is_owner,
            ):
                raise RoleHierarchyError(
                    "Cannot manage the roles of a member at or above your own rank"
                )

            self.db.execute(
                "DELETE FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
                (member.id, role_id),
            )

            # Invalidate caches
            from src.core.database import invalidate_pattern

            self.manager._cache_invalidate(self.manager._permission_cache_prefix)
            invalidate_pattern(f"perms:{member_user_id}:{server_id}:*")
            invalidate_pattern("has_perm:*")
            # Retire the target member's cached channel-view decisions so a
            # removed role's access is revoked on the very next check.
            get_channel_access_cache().bump(server_id, member_user_id)
            # Fail-closed eviction of the member/roster snapshots at the
            # mutation boundary (core callers bypass the HTTP helper).
            self._invalidate_member_role_change_caches(server_id, member_user_id)

            self.manager._log_audit(
                server_id,
                user_id,
                AuditLogAction.MEMBER_ROLE_REMOVE,
                "member",
                member_user_id,
                {"role_id": role_id},
            )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return True

    def assign_roles_from_whitelist(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        role_ids: List[SnowflakeID],
        allowed_role_ids: List[SnowflakeID],
        permission_snapshots: Optional[Dict[SnowflakeID, Any]] = None,
    ) -> List[SnowflakeID]:
        """Self-service role assignment for onboarding steps.

        Assigns the given roles to ``user_id``, but only those present in
        ``allowed_role_ids`` - the admin-defined whitelist captured in the
        onboarding step's options. Refuses the default role and any role that
        grants ``administrator`` -- including roles carrying a ``*`` wildcard
        that expands to every permission on lookup -- to prevent privilege
        escalation through self-service flows. Legacy/imported roles whose
        permission blob fails the normal validation are refused as well.

        ``permission_snapshots`` maps each authorized role id to the exact
        ``srv_roles.permissions`` string the grantability decision read. When
        supplied, the INSERT is bound to that payload (compare-and-swap) so a
        role widened after the check cannot be handed out with scopes the
        whitelist author never held. A missing/mismatched snapshot fails closed.

        Returns the list of role IDs actually assigned.
        """
        member = self.manager.get_member(server_id, user_id)
        if not member:
            raise MemberNotFoundError("Member not found")

        allowed = set(allowed_role_ids or [])
        # Validate the whole caller-selected id list before opening the write
        # transaction: one malformed entry in an otherwise valid batch must
        # fail closed with NO partial grants already committed.
        for selected_id in role_ids:
            if selected_id not in allowed:
                continue
            try:
                parse_id(selected_id, "role ID")
            except (HardeningViolation, TypeError, ValueError) as exc:
                raise PermissionDeniedError(
                    "Onboarding role whitelist contains a malformed role id"
                ) from exc
        now = self.manager._get_timestamp()
        assigned: List[SnowflakeID] = []
        # A grantability-verified payload is required for each role when the
        # caller supplies snapshots. Every key is an id from the batch that
        # authorized the grant, so parse EACH one through the strict ASCII
        # snowflake gate. Bare ``int()`` laundered bool/float/homoglyph keys
        # (``True``->1, ``6.9``->6, ``"٦"``->6) into a DIFFERENT role id and let
        # a malformed entry supply the CAS payload for that id's write. A bad
        # key fails the whole operation closed before any grant is made.
        snapshots: Dict[int, Any] = {}
        if permission_snapshots is not None:
            for raw_key, value in permission_snapshots.items():
                if value is None:
                    continue
                try:
                    snapshots[parse_id(raw_key, "permission snapshot role ID")] = value
                except (HardeningViolation, TypeError, ValueError) as exc:
                    raise PermissionDeniedError(
                        "Onboarding role whitelist has a malformed permission snapshot"
                    ) from exc

        # Self-service onboarding grants the same permission bits as
        # ``assign_role``, so it takes the same two advisory locks (fixed
        # 142 -> 143 order) and cannot race a gated write's re-check.
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(server_id) & 0x3FFFFFFF),
                )
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self.db.rollback()
                raise
        try:
            if not is_postgres:
                self.db.begin_transaction()

            # One audit INSERT per assigned role used to cost one INSERT plus
            # one autocommit each. Buffer them for the duration of the loop;
            # the context manager flushes on exit (including on error), so
            # every accepted audit row still reaches srv_audit_log.
            with self.manager._buffered_audit():
                for role_id in role_ids:
                    if role_id not in allowed:
                        continue
                    # ``selected_roles`` is a caller-supplied id list. Parse
                    # each entry with the same strict gate as the snapshot
                    # keys so a coercible token cannot launder into a
                    # different role id and reach the grant below.
                    try:
                        granted_role_id = parse_id(role_id, "role ID")
                    except (HardeningViolation, TypeError, ValueError) as exc:
                        raise PermissionDeniedError(
                            "Onboarding role whitelist contains a malformed role id"
                        ) from exc
                    # When the caller verified grantability against a payload
                    # snapshot, require it for this role. A missing/malformed
                    # snapshot fails closed (the check that authorized this
                    # write never produced a usable value for this role).
                    snapshot = None
                    if permission_snapshots is not None:
                        snapshot = snapshots.get(granted_role_id)
                        if not isinstance(snapshot, str):
                            continue
                    row = self.db.fetch_one(
                        "SELECT * FROM srv_roles WHERE id = ? AND deleted = 0",
                        (granted_role_id,),
                    )
                    if not row or row["server_id"] != server_id:
                        continue
                    if row["is_default"]:
                        continue

                    permissions = row["permissions"]
                    if isinstance(permissions, str):
                        try:
                            permissions = json.loads(permissions) if permissions else {}
                        except (TypeError, ValueError):
                            # A corrupt/legacy blob must never be treated as a
                            # harmless empty grant on a self-service path.
                            continue
                    if not isinstance(permissions, dict):
                        continue
                    try:
                        # Wildcards ("*", "namespace.*") expand to full grants
                        # in has_permission(). They are forbidden in freshly
                        # written roles, but a legacy/imported row could still
                        # carry one; never hand such a role out self-service.
                        validate_permission_dict(permissions)
                    except ValueError:
                        continue
                    # Checking the literal ``administrator`` key alone missed a
                    # role whose permissions contain a truthy ``*`` wildcard,
                    # which grants every permission on lookup.
                    if has_permission(permissions, "administrator"):
                        continue

                    existing = self.db.fetch_one(
                        "SELECT 1 FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
                        (member.id, granted_role_id),
                    )
                    if existing:
                        assigned.append(granted_role_id)
                        continue

                    # Bind the INSERT to the exact permission payload the
                    # grantability decision read (compare-and-swap, N745/N642).
                    # A role widened in the check->write gap makes the EXISTS
                    # guard false and the INSERT a no-op; fail closed with an
                    # error rather than handing out the escalated role.
                    guard_sql = ""
                    guard_params: tuple = ()
                    if permission_snapshots is not None:
                        guard_sql = (
                            " AND EXISTS (SELECT 1 FROM srv_roles pr "
                            "WHERE pr.id = ? AND pr.permissions = ?)"
                        )
                        guard_params = (granted_role_id, snapshot)
                    cursor = self.db.execute(
                        "INSERT INTO srv_member_roles "
                        "(id, member_id, role_id, assigned_at, assigned_by) "
                        "SELECT ?, ?, ?, ?, ? WHERE 1=1" + guard_sql,
                        (
                            self.manager._generate_id(),
                            member.id,
                            granted_role_id,
                            now,
                            user_id,
                            *guard_params,
                        ),
                    )
                    rowcount = getattr(cursor, "rowcount", None)
                    if isinstance(rowcount, int) and rowcount <= 0:
                        # The role changed after the grantability check. Roll
                        # back this transaction so no partial grant is kept.
                        raise PermissionDeniedError(
                            "Role changed concurrently; onboarding role is no "
                            "longer authorized"
                        )
                    self.manager._log_audit(
                        server_id,
                        user_id,
                        AuditLogAction.MEMBER_ROLE_ADD,
                        "member",
                        user_id,
                        {"role_id": granted_role_id},
                    )
                    assigned.append(granted_role_id)

            if assigned:
                from src.core.database import invalidate_pattern

                self.manager._cache_invalidate(self.manager._permission_cache_prefix)
                invalidate_pattern(f"perms:{user_id}:{server_id}:*")
                invalidate_pattern("has_perm:*")
                # Core-only onboarding grants bypass the HTTP role routes, so
                # evict the member/roster snapshots here at the write boundary.
                get_channel_access_cache().bump(server_id, user_id)
                self._invalidate_member_role_change_caches(server_id, user_id)

            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return assigned
