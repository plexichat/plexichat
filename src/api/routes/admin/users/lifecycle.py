"""
Lifecycle mixin - User lifecycle endpoints (force username change, cancel/delay
deletion, force purge).
"""

import time
from fastapi import Request, HTTPException

# Bound once at import time. The force-username-change handler used to execute
# ``from src.core import admin`` inside its body, so each request paid an
# identical module import dispatch for a request-invariant binding. Hoisting
# it here removes that repeated per-call lookup; attribute access still
# happens at call time (``admin.get_user_details(...)`` etc.), so domain
# behaviour, patchability and serialized output are unchanged.
from src.core import admin

from src.api.schemas.admin import ForceUsernameChangeRequest
from src.api.schemas.common import SuccessResponse
from .._audit import log_admin_mutation
from ..utils import (
    check_host_restriction,
    require_admin_permission,
    require_approved_request,
)
from .admin_users import (
    _assert_hierarchy_at_write,
    _can_manage_admin_at,
    _load_admin_hierarchy,
)
from .base import AdminUsersRouterProtocol
import utils.logger as logger


def _audit_force_purge_denial(db, admin_id: int, target_id: int, reason: str) -> None:
    """Record a refused force-purge in the forced DB audit sink.

    A successful purge records a ``FORCE_PURGED`` deletion-log entry, but
    every refusal of the execution decision (missing ``users.force_purge``,
    a target at/above the actor's position, or a missing second-admin
    approval) used to be a silent 401/403. Emit one failed
    ``users.force_purge`` row through the forced admin audit sink so the
    attempt stays queryable even under file-only auditing. Only a single
    fixed reason reaches the sink -- never target details, a submitted
    payload or the raw client IP -- and an audit failure must never turn
    the refusal into a 500.
    """
    try:
        from src.core.admin.permissions import log_admin_action

        log_admin_action(
            db,
            admin_id,
            "users.force_purge",
            "user",
            target_id,
            {"reason": reason},
            status="failed",
        )
    except Exception as exc:
        logger.warning(f"Failed to audit force-purge denial: {exc}")


class LifecycleMixin(AdminUsersRouterProtocol):
    async def admin_force_username_change(
        self, request: Request, user_id: str, body: ForceUsernameChangeRequest
    ):
        """
        Flag a user account to require a username change upon their next login.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.force_username_change")

        try:
            uid = self._parse_user_id(user_id)
            if body.ban_current:
                user = admin.get_user_details(uid)
                if user:
                    admin.add_banned_username(
                        user.username, body.reason or "Forced change", admin_id, False
                    )
            admin.force_username_change(uid, True)

            # SECURITY: audit trail for admin-initiated username changes. A
            # forced change mutates account state (the target is blocked from
            # normal access until they change their username, and the current
            # username may be blacklisted), so route it through the shared
            # privileged sink. That forces the row into the DB audit table and
            # drops stale request-scoped admin authorization snapshots.
            log_admin_mutation(
                request,
                admin_id,
                "force_username_change",
                "user",
                uid,
                {"message": body.reason} if body.reason else None,
            )

            return SuccessResponse(
                success=True, message="Username change forced successfully"
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def admin_cancel_account_deletion(self, request: Request, user_id: str):
        """
        Cancel a scheduled account deletion and restore the account to 'active' status.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.edit")

        auth = self._get_auth()
        try:
            uid = self._parse_user_id(user_id)
            auth.cancel_account_deletion(uid, admin_id=int(admin_id))
            # Cancelling a scheduled erasure restores an account to active
            # state: record actor/action/target in the admin audit sink.
            log_admin_mutation(request, admin_id, "user.deletion.cancel", "user", uid)
            return SuccessResponse(
                success=True, message="Account deletion cancelled successfully"
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )
        except Exception as e:
            logger.error(f"Admin failed to cancel deletion for {user_id}: {e}")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def admin_delay_account_deletion(
        self, request: Request, user_id: str, deletion_at: int
    ):
        """
        Set a new deletion date for a scheduled account deletion.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.edit")

        auth = self._get_auth()
        try:
            uid = self._parse_user_id(user_id)
            now = int(time.time())
            if deletion_at < now:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "deletion_at must be in the future",
                        }
                    },
                )
            auth.delay_account_deletion(uid, deletion_at, admin_id=int(admin_id))
            # Extending the grace period moves a scheduled erasure: record
            # actor/action/target plus the new (non-secret) deadline.
            log_admin_mutation(
                request,
                admin_id,
                "user.deletion.delay",
                "user",
                uid,
                {"deletion_at": int(deletion_at)},
            )
            logger.info(f"Admin {admin_id} delayed deletion for user {uid}")
            return SuccessResponse(
                success=True, message="Account deletion delayed successfully"
            )
        except (ValueError, Exception) as e:
            error_msg = str(e)
            if "not scheduled for deletion" in error_msg.lower():
                logger.warning(f"Admin failed to delay deletion for {user_id}: {e}")
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Account is not scheduled for deletion",
                        }
                    },
                )

            if isinstance(e, ValueError):
                logger.warning(f"Admin failed to delay deletion for {user_id}: {e}")
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid input"}},
                )

            logger.error(f"Admin failed to delay deletion for {user_id}: {e}")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def admin_force_purge_account(self, request: Request, user_id: str):
        """
        Immediately purge a user account, bypassing the grace period.
        This is irreversible and should only be used in extreme cases.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.force_purge")

        db = self._get_db()
        auth = self._get_auth()
        try:
            uid = self._parse_user_id(user_id)
            # A force purge is a destructive admin-targeting mutation: the
            # reaper cascade removes the target's admin role assignments and
            # auth account. Every other admin-targeting route (update/delete/
            # toggle-status, ban/unban admin, force-password-change) refuses a
            # target at or above the actor's position. Refuse here too, fail
            # closed on lookup errors, and re-assert at write time against a
            # concurrent promotion/revocation.
            # Every refusal of the execution decision below is a managed
            # destructive-write refusal whose success path records
            # ``FORCE_PURGED``. Leave one queryable failed row with a single
            # fixed reason instead of a silent 403.
            try:
                hierarchy = _load_admin_hierarchy(db, int(admin_id), uid)
                if hierarchy["target_exists"] and not _can_manage_admin_at(
                    int(admin_id),
                    uid,
                    hierarchy["current_pos"],
                    hierarchy["target_pos"],
                ):
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error": {
                                "code": 403,
                                "message": "Cannot purge admins at or above your own position",
                            }
                        },
                    )
                if hierarchy["target_exists"]:
                    _assert_hierarchy_at_write(db, int(admin_id), uid)

                # ``users.force_purge`` is a canonical approval-required action
                # (see APPROVAL_REQUIRED_ACTIONS and docs/admin/user-management.md):
                # in a multi-admin deployment a single admin must not be able to
                # irreversibly erase an account -- especially a privileged one --
                # without the documented second-admin approval. Every other
                # approval-required destructive route enforces this gate; the
                # force-purge route was the lone exception. Place it after the
                # hierarchy checks so a blocked upward/self purge cannot consume
                # a valid approval, but before any erasure side effect.
                # Bind the single-use approval to the exact account being purged
                # and to this acting admin: approval to purge user X must not be
                # spent purging a different user Y (or by a different admin). The
                # scope/hierarchy checks above are the execution-time privilege
                # check.
                require_approved_request(
                    "users.force_purge", target_context=(uid, int(admin_id))
                )
            except Exception:
                _audit_force_purge_denial(db, int(admin_id), uid, "force_purge_denied")
                raise

            auth.force_purge_account(uid, admin_id=int(admin_id))

            # A force purge irreversibly erases the account. Record it in the
            # shared DB-backed admin audit sink with the server-authenticated
            # actor, never a caller-supplied value. The purge cascade deletes
            # admin audit rows keyed to the target, so write the row after the
            # erasure to keep the acting admin recoverable.
            log_admin_mutation(
                request,
                int(admin_id),
                "users.force_purge",
                "user",
                uid,
                {"reason": "Admin force purge"},
            )
            logger.warning(f"Admin {admin_id} force-purged user {uid}")

            try:
                from src.utils.system_alerts import record_system_alert

                record_system_alert(
                    "user_purged",
                    {"user_id": str(uid), "purged_by": str(admin_id)},
                    source="admin",
                    severity="warning",
                    target_path="#users",
                )
            except Exception as alert_error:
                logger.debug(f"admin user lifecycle alert failed: {alert_error}")

            return SuccessResponse(success=True, message="Account purged successfully")
        except HTTPException:
            raise
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )
        except Exception as e:
            logger.error(f"Admin failed to force purge {user_id}: {e}")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )
