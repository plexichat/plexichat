"""Role CRUD: creation, lookup, update, deletion and hierarchy moves."""

import json
from typing import Any, Optional, List, Dict

import utils.logger as logger

from src.core.base import SnowflakeID
from src.core.security.hardening import HardeningViolation
from src.core.security.hardening.text import reject_control_characters

from ...models import Role, AuditLogAction
from ...manager.converters import _row_to_role
from ...exceptions import (
    RoleNotFoundError,
    RoleHierarchyError,
    DefaultRoleError,
    InvalidRoleNameError,
    ServerLimitReachedError,
)
from ...permission_utils import (
    can_manage_role,
    get_highest_role_position,
    validate_permission_dict,
    check_permissions_grantable,
)
from .authz import role_edit_decision
from .protocol import RoleHandlerProtocol


def _is_genuine_owner(server: Any, user_id: SnowflakeID) -> bool:
    """Only a genuine ``int`` owner id from an authoritative row proves ownership.

    ``assign_role`` refuses to treat a malformed ``srv_servers.owner_id`` as
    proof of ownership (``type(fresh_owner_id) is not int`` -> fail closed). The
    role-CRUD paths must apply the same rule: a loose ``server.owner_id ==
    user_id`` let a malformed-but-coercible value (a float id such as ``100.0``,
    or ``True``) compare equal to a non-owner's id and hand them owner-level
    authority -- bypassing the rank ceiling on ``update_role``/``delete_role``/
    ``move_role`` and the @everyone-role protection. A row that cannot attest to
    a genuine integer owner grants nothing.
    """
    if server is None:
        return False
    owner_id = server.owner_id
    # type() (not isinstance) also rejects bool, which is an int subclass.
    if type(owner_id) is not int:
        return False
    return owner_id == int(user_id)


def _is_genuine_server_owner(server, user_id) -> bool:
    """Only an authoritative integer ``srv_servers.owner_id`` grants owner authority.

    ``role_edit_decision`` lets the server owner bypass BOTH the capability and
    the rank gate. A loose ``server.owner_id == user_id`` let a TEXT/REAL-affinity
    column value (``"5"``, ``5.9``, ``True``) mark a non-owner member as the
    owner, so a low-ranked ``roles.manage`` holder could edit any role in the
    server and grant scopes it did not hold. Fail closed unless the projected
    id is a genuine int, as the override and member-assignment paths already do.
    """
    if server is None:
        return False
    try:
        return type(server.owner_id) is int and server.owner_id == int(user_id)
    except (TypeError, ValueError):
        return False


# One statement re-checks the per-server role cap at the instant of the insert.
# The old flow ran a separate ``SELECT COUNT(*)`` for ``max_roles_per_server``
# and only then issued a separate bare ``INSERT``; two concurrent creators could
# both read a below-cap count and both insert, pushing a server over
# ``max_roles_per_server`` (a TOCTOU quota bypass). The guard subquery sees the
# table state *before* the new row exists, so exactly the callers that still fit
# get a row and ``rowcount == 0`` is an authoritative "limit reached" signal.
# SQLite serialises this single statement with its write lock; PostgreSQL's
# READ COMMITTED snapshot would let two statements both see a stale count, so
# create_role() additionally takes an advisory xact lock (see there).
_ATOMIC_ROLE_INSERT_SQL = """
INSERT INTO srv_roles
    (id, server_id, name, permissions, color, hoist, mentionable, position,
     created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM srv_roles WHERE server_id = ? AND deleted = 0) < ?
"""


class RoleCrudMixin(RoleHandlerProtocol):
    def validate_role_name(self, name: str) -> str:
        """Validate and sanitize role name."""
        if not name or not name.strip():
            raise InvalidRoleNameError("Role name cannot be empty")

        try:
            name = reject_control_characters(name, "Role name")
        except HardeningViolation as exc:
            raise InvalidRoleNameError(str(exc), name) from exc

        name = name.strip()
        max_len = self.manager._config.get("role_name_max_length", 100)
        if len(name) > max_len:
            raise InvalidRoleNameError(
                f"Role name cannot exceed {max_len} characters", name
            )
        return name

    def _audit_role_create_denial(
        self, user_id: SnowflakeID, server_id: SnowflakeID, reason: str
    ) -> None:
        """Record a refused server-role creation in the forced DB audit sink.

        Successful creation writes a ``ROLE_CREATE`` row; the refusal used to
        be silent. Only one fixed reason reaches the sink -- never a permission
        name, role name, payload or raw IP -- and a failed audit write must
        never turn the refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_role.create",
                "server_role",
                server_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit server role-create denial: {exc}")

    def _audit_role_delete_denial(
        self, user_id: SnowflakeID, server_id: SnowflakeID, reason: str
    ) -> None:
        """Record a refused server-role deletion in the forced DB audit sink.

        Successful deletion writes a ``ROLE_DELETE`` row to ``srv_audit_log``;
        the refusal used to be silent. Only one fixed reason reaches the sink
        -- never a permission name, role name, payload or raw IP -- and a
        failed audit write must never turn the refusal into a 500.
        """
        try:
            from src.core.admin.permissions import log_admin_action

            log_admin_action(
                self.db,
                user_id,
                "server_role.delete",
                "server_role",
                server_id,
                {"reason": reason},
                status="failed",
            )
        except Exception as exc:
            logger.warning(f"Failed to audit server role-delete denial: {exc}")

    def create_role(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
        permissions: Optional[Dict[str, bool]] = None,
        color: Optional[str] = None,
        hoist: bool = False,
        mentionable: bool = False,
    ) -> Role:
        """Create a new role in a server."""
        try:
            self.manager.require_permission(user_id, server_id, "roles.manage")
        except Exception:
            # A caller without roles.manage is refused at the same boundary
            # the success path audits; leave one queryable failed row with a
            # fixed reason instead of a silent 403.
            self._audit_role_create_denial(user_id, server_id, "role_creation_denied")
            raise
        name = self.validate_role_name(name)

        # Permission dicts are validated against the SERVER_PERMISSIONS
        # vocabulary; wildcards ("*", "namespace.*") must never be persisted.
        validate_permission_dict(permissions)
        # A role editor may only grant permissions they possess themselves,
        # otherwise any roles.manage holder could self-escalate to
        # administrator.
        editor_perms = self.get_permissions(user_id, server_id)
        try:
            check_permissions_grantable(editor_perms, permissions)
        except Exception:
            # Granting a permission the editor does not hold is privilege
            # laundering. The success path writes ROLE_CREATE, so the refusal
            # must leave the same forced-DB operator trail with a fixed reason.
            self._audit_role_create_denial(user_id, server_id, "role_creation_denied")
            raise

        # L2: the configured per-server role cap. This early read is only
        # advisory feedback (it avoids an expensive insert for an obviously
        # full server); it is NOT the authoritative check. Two concurrent
        # creators can both read a below-cap count, so the atomic guarded
        # INSERT below is what actually enforces `max_roles_per_server`.
        max_roles = self.manager._config.get("max_roles_per_server", 250)
        count_row = self.db.fetch_one(
            "SELECT COUNT(*) as count FROM srv_roles "
            "WHERE server_id = ? AND deleted = 0",
            (server_id,),
        )
        role_count = count_row["count"] if count_row else 0
        if role_count >= max_roles:
            raise ServerLimitReachedError(
                f"Server has reached the maximum of {max_roles} roles",
                limit=max_roles,
            )

        pos_row = self.db.fetch_one(
            "SELECT COALESCE(MAX(position), 0) + 1 as next_pos FROM srv_roles WHERE server_id = ? AND deleted = 0",
            (server_id,),
        )
        position = pos_row["next_pos"] if pos_row else 1

        # Hierarchy on creation: a non-owner cannot create a role at or above
        # their own highest role, so clamp the new role below it.
        server_row = self.manager.get_server(server_id, user_id)
        is_owner = _is_genuine_owner(server_row, user_id) and _is_genuine_server_owner(
            server_row, user_id
        )
        if not is_owner:
            user_roles = self.manager._get_member_role_rows(server_id, user_id)
            user_highest = get_highest_role_position(user_roles)
            if user_highest > 0 and position >= user_highest:
                position = user_highest - 1

        now = self.manager._get_timestamp()
        role_id = self.manager._generate_id()

        # PostgreSQL READ COMMITTED would let two concurrent guarded INSERTs
        # both see a stale count. Serialise per server with an advisory xact
        # lock. Namespace 141 stays clear of the invite (1/2), emoji (100/101),
        # sticker (102), soundboard (120), webhook (130) and scheduled-event
        # (140) quota locks; masking to 30 bits keeps the second key in signed
        # int4 range.
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (141, int(server_id) & 0x3FFFFFFF),
                )
                # Namespace 143 is the server-scoped permission guard shared
                # with update_role (which always takes 142 -> 143). Taking it
                # after the role-quota lock keeps the order ascending (141 ->
                # 143) with no cycle, and serialises the authoritative verdict
                # below against a concurrent roles.manage revocation.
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

            # SECURITY: the ``roles.manage`` gate and the grantability ceiling
            # above were computed BEFORE this transaction and its advisory
            # locks. ``update_role`` rewrites permission bits under the shared
            # 142 -> 143 advisory locks, so a revocation can land in the
            # check->write gap and still mint a role carrying permissions the
            # editor no longer holds. Re-derive both verdicts from
            # authoritative state under the held transaction and fail closed.
            self.manager.require_permission(user_id, server_id, "roles.manage")
            fresh_editor_perms = self.get_permissions(user_id, server_id)
            check_permissions_grantable(fresh_editor_perms, permissions)

            # The new role's position was clamped against the actor's rank
            # BEFORE this transaction. A demotion in the gap leaves that clamp
            # stale and mints a role above the actor; re-derive the rank under
            # the held lock and re-clamp, mirroring move_role's destination
            # ceiling.
            fresh_server = self.manager.get_server(server_id, user_id)
            fresh_is_owner = _is_genuine_owner(
                fresh_server, user_id
            ) and _is_genuine_server_owner(fresh_server, user_id)
            if not fresh_is_owner:
                fresh_user_roles = self.manager._get_member_role_rows(
                    server_id, user_id
                )
                fresh_user_highest = get_highest_role_position(fresh_user_roles)
                if fresh_user_highest > 0 and position >= fresh_user_highest:
                    position = fresh_user_highest - 1

            cursor = self.db.execute(
                _ATOMIC_ROLE_INSERT_SQL,
                (
                    role_id,
                    server_id,
                    name,
                    json.dumps(permissions or {}),
                    color,
                    1 if hoist else 0,
                    1 if mentionable else 0,
                    position,
                    now,
                    now,
                    server_id,
                    max_roles,
                ),
            )
            # rowcount 0 means the count guard found the server already at (or
            # over) its role cap at insert time — a concurrent creator won the
            # race. Roll back and surface the same quota error the advisory
            # check would have raised.
            if getattr(cursor, "rowcount", 0) == 0:
                raise ServerLimitReachedError(
                    f"Server has reached the maximum of {max_roles} roles",
                    limit=max_roles,
                )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

        self.manager._log_audit(
            server_id, user_id, AuditLogAction.ROLE_CREATE, "role", role_id
        )
        result = self.manager.get_role(role_id, user_id)
        assert result is not None
        return result

    def get_role(self, role_id: SnowflakeID, user_id: SnowflakeID) -> Optional[Role]:
        """Get a role by ID."""
        row = self.db.fetch_one(
            "SELECT * FROM srv_roles WHERE id = ? AND deleted = 0",
            (role_id,),
        )
        if not row:
            return None
        if not self.manager._is_member(row["server_id"], user_id):
            return None
        return _row_to_role(row)

    def get_roles(self, user_id: SnowflakeID, server_id: SnowflakeID) -> List[Role]:
        """Get all roles in a server."""
        self.manager.require_permission(user_id, server_id, "roles.manage")
        rows = self.db.fetch_all(
            "SELECT * FROM srv_roles WHERE server_id = ? AND deleted = 0 ORDER BY position DESC",
            (server_id,),
        )
        return [_row_to_role(row) for row in rows]

    def update_role(
        self,
        user_id: SnowflakeID,
        role_id: SnowflakeID,
        name: Optional[str] = None,
        permissions: Optional[Dict[str, bool]] = None,
        color: Optional[str] = None,
        hoist: Optional[bool] = None,
        mentionable: Optional[bool] = None,
        position: Optional[int] = None,
    ) -> Role:
        """Update role settings."""
        role = self.get_role(role_id, user_id)
        if not role:
            raise RoleNotFoundError("Role not found")
        self.manager.require_permission(user_id, role.server_id, "roles.manage")

        # Check hierarchy
        user_roles = self.manager._get_member_role_rows(role.server_id, user_id)
        server = self.manager.get_server(role.server_id, user_id)
        is_owner = _is_genuine_owner(server, user_id) and _is_genuine_server_owner(
            server, user_id
        )

        # Every member holds the default (@everyone) role, so rewriting its
        # permission bits hands the capability to the whole server. The
        # ``check_permissions_grantable`` check below only requires that the
        # editor *possesses* each bit, so a moderator holding ``roles.manage``
        # could otherwise grant it (or any bit they hold) to everyone and
        # escalate every member. Rename/move/delete are already owner-only for
        # this role; the remaining editable fields (permissions, color, hoist,
        # mentionable) must be too. Fail closed: a missing/malformed owner row
        # cannot prove the actor is the owner, so the edit is refused.
        if role.is_default and not is_owner:
            raise DefaultRoleError("Only the server owner may modify the default role")

        # The hierarchy decision and the grantability guard ask the same
        # request-invariant question: the editor's server-scoped permission set
        # for this server. No role/membership write happens between them, so
        # resolve the cache lookup once and share the authoritative result
        # instead of building the same permission dict twice. Fail-closed
        # semantics are unchanged: an empty/unreadable dict grants nothing to
        # either gate, exactly as two separate lookups did.
        editor_perms = self.get_permissions(user_id, role.server_id)
        # The hierarchy rule is a Decision now, so a refusal carries which rule
        # fired (capability_missing / rank_too_low) instead of one generic error.
        decision = role_edit_decision(
            user_id=user_id,
            user_roles=user_roles,
            target_position=role.position,
            permissions=editor_perms,
            is_owner=is_owner,
        )
        if not decision:
            raise RoleHierarchyError(
                "Cannot modify a role at or above your highest role"
            )

        if permissions is not None:
            validate_permission_dict(permissions)
            check_permissions_grantable(editor_perms, permissions)

        if position is not None and position != role.position:
            if role.is_default:
                raise DefaultRoleError("Cannot move the default role")
            user_highest = get_highest_role_position(user_roles)
            if not is_owner and position >= user_highest:
                raise RoleHierarchyError(
                    "Cannot move a role to or above your highest role"
                )

        updates = []
        params = []
        changes = {}

        if name is not None:
            if role.is_default:
                raise DefaultRoleError("Cannot rename the default role")
            name = self.validate_role_name(name)
            updates.append("name = ?")
            params.append(name)
            changes["name"] = {"old": role.name, "new": name}

        if permissions is not None:
            updates.append("permissions = ?")
            params.append(json.dumps(permissions))
            changes["permissions"] = {"old": role.permissions, "new": permissions}

        if color is not None:
            updates.append("color = ?")
            params.append(color)
            changes["color"] = {"old": role.color, "new": color}

        if hoist is not None:
            updates.append("hoist = ?")
            params.append(1 if hoist else 0)
            changes["hoist"] = {"old": role.hoist, "new": hoist}

        if mentionable is not None:
            updates.append("mentionable = ?")
            params.append(1 if mentionable else 0)
            changes["mentionable"] = {"old": role.mentionable, "new": mentionable}

        if position is not None and position != role.position:
            updates.append("position = ?")
            params.append(position)
            changes["position"] = {"old": role.position, "new": position}

        if updates:
            # Whitelist of allowed column names for UPDATE. ``updated_at`` is
            # deliberately absent: every statement below already writes it, so
            # keeping an ``updated_at = ?`` entry here would emit
            # "SET updated_at = ?, updated_at = ?", which PostgreSQL rejects
            # with "multiple assignments to same column".
            allowed_columns = {
                "name",
                "color",
                "hoist",
                "mentionable",
                "permissions",
                "position",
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
            # Re-assert the position the hierarchy decision was made against at
            # write time. Without this CAS predicate the read-then-write window
            # lets a concurrent promotion turn a previously-authorized edit of
            # a lower role into an edit of a role at/above the actor's rank.
            query = (
                "UPDATE srv_roles SET " + set_clause + " WHERE id = ? AND position = ?"
            )

            # A role update rewrites the permission bits that gate both
            # ``events.manage`` and ``server.manage``. Take the SAME advisory
            # locks those gated writes take, keyed by the same server_id, so a
            # re-check + write in delete_event/update_server cannot race this
            # revocation. Both locks are always acquired in ascending order
            # (142 then 143); gated writers take only one of the two, so there
            # is no lock-order cycle (deadlock avoidance). SQLite serialises
            # writers with its own write lock.
            is_postgres = getattr(self.db, "type", "") == "postgres"
            if is_postgres:
                self.db.begin_transaction()
                try:
                    self.db.execute(
                        "SELECT pg_advisory_xact_lock(?, ?)",
                        (142, int(role.server_id) & 0x3FFFFFFF),
                    )
                    self.db.execute(
                        "SELECT pg_advisory_xact_lock(?, ?)",
                        (143, int(role.server_id) & 0x3FFFFFFF),
                    )
                except Exception:
                    self.db.rollback()
                    raise
            try:
                if not is_postgres:
                    self.db.begin_transaction()

                # SECURITY: the ``roles.manage`` verdict, the editor's permission
                # payload and the role-edit hierarchy decision were all resolved
                # BEFORE this transaction acquired the shared 142 -> 143 advisory
                # locks. A peer ``update_role`` (serialized on those same locks)
                # can revoke the editor's authority in that gap, yet the write
                # below only CAS-checks the role's position -- not the editor's
                # authority. Re-derive the whole verdict under the held lock,
                # immediately before the privileged permissions UPDATE, so a
                # revocation that landed in the gap is observed and fails closed.
                self.manager.require_permission(user_id, role.server_id, "roles.manage")
                fresh_editor_perms = self.get_permissions(user_id, role.server_id)
                if permissions is not None:
                    check_permissions_grantable(fresh_editor_perms, permissions)
                fresh_user_roles = self.manager._get_member_role_rows(
                    role.server_id, user_id
                )
                fresh_server = self.manager.get_server(role.server_id, user_id)
                fresh_is_owner = _is_genuine_owner(fresh_server, user_id)
                # The owner-only @everyone gate above also ran before the lock.
                # ``transfer_ownership`` is CAS-guarded but takes none of these
                # advisory locks, so ownership can move in the check->write gap
                # and the former owner would keep rewriting the permission bits
                # every member inherits from the default role. Re-assert the
                # gate against the fresh owner verdict and fail closed.
                if role.is_default and not fresh_is_owner:
                    raise DefaultRoleError(
                        "Only the server owner may modify the default role"
                    )
                if not role_edit_decision(
                    user_id=user_id,
                    user_roles=fresh_user_roles,
                    target_position=role.position,
                    permissions=fresh_editor_perms,
                    is_owner=fresh_is_owner,
                ):
                    raise RoleHierarchyError(
                        "Cannot modify a role at or above your highest role"
                    )

                # The destination ceiling for a ``position`` change was
                # validated pre-lock only. ``move_role`` re-derives it under
                # this same lock: a demotion in the gap can drop the actor
                # below the requested position while the target role's *old*
                # position still passes the hierarchy decision above. Re-assert
                # it so the position parameter cannot bypass move_role's guard.
                if position is not None and position != role.position:
                    fresh_user_highest = get_highest_role_position(fresh_user_roles)
                    if not fresh_is_owner and position >= fresh_user_highest:
                        raise RoleHierarchyError(
                            "Cannot move a role to or above your highest role"
                        )

                cursor = self.db.execute(query, (*set_params, role_id, role.position))
                rowcount = getattr(cursor, "rowcount", None)
                if isinstance(rowcount, int) and rowcount <= 0:
                    raise RoleHierarchyError("Role changed concurrently, retry")

                self.manager._log_audit(
                    role.server_id,
                    user_id,
                    AuditLogAction.ROLE_UPDATE,
                    "role",
                    role_id,
                    changes,
                )

                # Role permission changes affect every member holding the role,
                # so the cached permission snapshots for the whole server must
                # be dropped or revocations would not take effect until TTL.
                self.manager._invalidate_server_permission_caches(role.server_id)
                self.db.commit()
            except Exception:
                self.db.rollback()
                raise

        updated_role = self.get_role(role_id, user_id)
        assert updated_role is not None
        return updated_role

    def delete_role(self, user_id: SnowflakeID, role_id: SnowflakeID) -> bool:
        """Delete a role."""
        role = self.get_role(role_id, user_id)
        if not role:
            raise RoleNotFoundError("Role not found")
        try:
            self.manager.require_permission(user_id, role.server_id, "roles.manage")
            if role.is_default:
                raise DefaultRoleError("Cannot delete the default role")

            # Check hierarchy
            user_roles = self.manager._get_member_role_rows(role.server_id, user_id)
            server = self.manager.get_server(role.server_id, user_id)
            is_owner = _is_genuine_owner(server, user_id) and _is_genuine_server_owner(
                server, user_id
            )

            if not can_manage_role(user_roles, {"position": role.position}, is_owner):
                raise RoleHierarchyError(
                    "Cannot delete a role at or above your highest role"
                )
        except Exception:
            # Every refusal above is a managed write refusal whose success
            # path writes ROLE_DELETE. Leave one queryable failed row with a
            # single fixed reason instead of a silent 403/400.
            self._audit_role_delete_denial(
                user_id, role.server_id, "role_delete_denied"
            )
            raise

        # Re-assert the position the hierarchy decision was made against at
        # write time, mirroring update_role. Without this CAS predicate a
        # concurrent promotion between the check above and this write turns a
        # previously-authorized deletion of a lower role into the deletion of a
        # role now at/above the actor's rank.
        # Deleting a role revokes its bits for every holder, gating both
        # ``events.manage`` and ``server.manage``. Take the same two advisory
        # locks as those gated writes, in the fixed 142 -> 143 order, so no
        # re-check + write can race this revocation.
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(role.server_id) & 0x3FFFFFFF),
                )
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(role.server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self.db.rollback()
                raise
        try:
            if not is_postgres:
                self.db.begin_transaction()

            # SECURITY: the ``roles.manage`` verdict and the hierarchy decision
            # above were resolved BEFORE this transaction acquired the shared
            # 142 -> 143 advisory locks. A peer ``update_role`` (serialized on
            # those same locks) can demote the actor in that gap, yet the CAS
            # below only checks the target role's position -- not the actor's
            # authority -- so a de-authorized actor still deletes the role.
            # Re-derive the whole verdict under the held lock, immediately
            # before the privileged delete, and fail closed. Mirrors the
            # re-derivation ``update_role`` performs in this same module.
            self.manager.require_permission(user_id, role.server_id, "roles.manage")
            fresh_owner = self.db.fetch_one(
                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                (role.server_id,),
            )
            if not fresh_owner:
                raise RoleHierarchyError(
                    "Cannot delete role: server not found at write time"
                )
            fresh_owner_id = fresh_owner["owner_id"]
            if type(fresh_owner_id) is not int:
                raise RoleHierarchyError(
                    "Cannot delete role: malformed server owner row"
                )
            fresh_is_owner = fresh_owner_id == int(user_id)
            fresh_user_roles = self.manager._get_member_role_rows(
                role.server_id, user_id
            )
            if not can_manage_role(
                fresh_user_roles,
                {"position": role.position},
                fresh_is_owner,
            ):
                raise RoleHierarchyError(
                    "Cannot delete a role at or above your highest role"
                )

            cursor = self.db.execute(
                "UPDATE srv_roles SET deleted = 1 WHERE id = ? AND position = ?",
                (role_id, role.position),
            )
            rowcount = getattr(cursor, "rowcount", None)
            if isinstance(rowcount, int) and rowcount <= 0:
                raise RoleHierarchyError("Role changed concurrently, retry")

            self.db.execute(
                "DELETE FROM srv_member_roles WHERE role_id = ?", (role_id,)
            )

            # Members who held the deleted role lose its permissions
            # immediately; drop the cached snapshots so they are recomputed.
            self.manager._invalidate_server_permission_caches(role.server_id)

            self.manager._log_audit(
                role.server_id, user_id, AuditLogAction.ROLE_DELETE, "role", role_id
            )
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        return True

    def move_role(
        self, user_id: SnowflakeID, role_id: SnowflakeID, position: int
    ) -> Role:
        """Move a role to a new position in hierarchy."""
        role = self.get_role(role_id, user_id)
        if not role:
            raise RoleNotFoundError("Role not found")
        self.manager.require_permission(user_id, role.server_id, "roles.manage")

        if role.is_default:
            raise DefaultRoleError("Cannot move the default role")

        # Check hierarchy
        user_roles = self.manager._get_member_role_rows(role.server_id, user_id)
        server = self.manager.get_server(role.server_id, user_id)
        is_owner = _is_genuine_owner(server, user_id) and _is_genuine_server_owner(
            server, user_id
        )

        if not can_manage_role(user_roles, {"position": role.position}, is_owner):
            raise RoleHierarchyError("Cannot move a role at or above your highest role")

        user_highest = max((r.get("position", 0) for r in user_roles), default=0)
        if position >= user_highest and not is_owner:
            raise RoleHierarchyError("Cannot move role above your highest role")

        # A repeated move to the role's current position changes nothing. The
        # unconditional write below used to bump updated_at and retire every
        # cached permission snapshot for the whole server, forcing a full
        # rebuild on the next permission check even though no ordering (and
        # therefore no verdict) changed. Every authorization check above still
        # runs; skip only the redundant write, invalidation and second read,
        # returning the row already fetched for those checks.
        if int(position) == int(role.position):
            return role

        # A role move rewrites position, which is the tie-breaker for the
        # hierarchy and for channel overrides, so it can invalidate the same
        # permission gates as update_role/delete_role. Take the SAME shared
        # advisory locks (142 -> 143, keyed by server_id) those RBAC mutations
        # take, in the fixed ascending order, so this re-check + write cannot
        # race a concurrent role change. SQLite serialises writers itself.
        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            self.db.begin_transaction()
            try:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (142, int(role.server_id) & 0x3FFFFFFF),
                )
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (143, int(role.server_id) & 0x3FFFFFFF),
                )
            except Exception:
                self.db.rollback()
                raise
        try:
            if not is_postgres:
                self.db.begin_transaction()

            # SECURITY: the ``roles.manage`` verdict, the target-rank check and
            # the destination ceiling above were all resolved BEFORE this
            # transaction acquired the shared 142 -> 143 advisory locks. A peer
            # update_role/assign_role (serialized on those same locks) can
            # demote the actor in that gap, yet the CAS below only checks the
            # *target role's* position -- not the actor's authority. Re-derive
            # the whole verdict under the held lock, immediately before the
            # privileged move, and fail closed. Mirrors update_role/delete_role.
            self.manager.require_permission(user_id, role.server_id, "roles.manage")
            fresh_owner = self.db.fetch_one(
                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                (role.server_id,),
            )
            if not fresh_owner:
                raise RoleHierarchyError(
                    "Cannot move role: server not found at write time"
                )
            fresh_owner_id = fresh_owner["owner_id"]
            if type(fresh_owner_id) is not int:
                raise RoleHierarchyError("Cannot move role: malformed server owner row")
            fresh_is_owner = fresh_owner_id == int(user_id)
            fresh_user_roles = self.manager._get_member_role_rows(
                role.server_id, user_id
            )
            if not can_manage_role(
                fresh_user_roles, {"position": role.position}, fresh_is_owner
            ):
                raise RoleHierarchyError(
                    "Cannot move a role at or above your highest role"
                )
            fresh_user_highest = max(
                (r.get("position", 0) for r in fresh_user_roles), default=0
            )
            if position >= fresh_user_highest and not fresh_is_owner:
                raise RoleHierarchyError("Cannot move role above your highest role")

            # Re-assert the position the hierarchy decision was made against at
            # write time, mirroring update_role and delete_role. Without this CAS
            # predicate the read-then-write window lets a concurrent promotion turn
            # a previously-authorized move of a lower role into a move of a role
            # that is now at/above the actor's own rank. Refuse the stale write
            # rather than acting on an authorization decision that no longer holds.
            cursor = self.db.execute(
                "UPDATE srv_roles SET position = ?, updated_at = ? "
                "WHERE id = ? AND position = ?",
                (position, self.manager._get_timestamp(), role_id, role.position),
            )
            rowcount = getattr(cursor, "rowcount", None)
            if isinstance(rowcount, int) and rowcount <= 0:
                raise RoleHierarchyError("Role changed concurrently, retry")

            # Position is the tie-breaker for channel overrides (a higher role's
            # deny wins an allow from a lower role) and for role hierarchy. Moving
            # a role therefore changes resolved permissions for every member who
            # holds it, so retire the server's cached snapshots and decision epochs
            # or the old ordering keeps serving stale grants/denials until TTL.
            self.manager._invalidate_server_permission_caches(role.server_id)
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

        result = self.get_role(role_id, user_id)
        assert result is not None
        return result
