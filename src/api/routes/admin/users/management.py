"""
Management mixin - User profile CRUD, badges, notes, and tier endpoints.
"""

from fastapi import Request, HTTPException

# Bound once at import time. Every management handler used to execute
# ``from src.core import admin`` inside its body, so each request paid an
# identical module import dispatch for a request-invariant binding. Hoisting
# it here removes that repeated per-call lookup; attribute access still
# happens at call time (``admin.get_user_details(...)`` etc.), so domain
# behaviour, patchability and serialized output are unchanged.
from src.core import admin

from src.api.schemas.admin import (
    UserDetailsResponse,
    UserTierUpdate,
    UserBadgeUpdateResponse,
    UserNotesResponse,
    UserNotesUpdate,
)
from src.api.schemas.common import SuccessResponse
from src.core.telemetry.scrubbing import redact_secrets
from .._audit import log_admin_mutation
from ..utils import check_host_restriction, require_admin_permission
from .base import AdminUsersRouterProtocol


class ManagementMixin(AdminUsersRouterProtocol):
    async def get_user_details(self, request: Request, user_id: str):
        """
        Retrieve comprehensive information for a specific user.
        """
        check_host_restriction(request)
        require_admin_permission(request, "users.read")

        try:
            uid = self._parse_user_id(user_id)
            user = admin.get_user_details(uid)
            if not user:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "User not found"}},
                )
            return UserDetailsResponse(
                id=str(user.id),
                username=user.username,
                email=user.email,
                tier=user.tier,
                badges=user.badges,
                created_at=user.created_at,
                last_login=user.last_login,
                account_locked=user.account_locked,
                locked_until=user.locked_until,
                force_username_change=user.force_username_change,
                deletion_status=user.deletion_status,
                deletion_at=user.deletion_at,
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def get_user_storage(self, request: Request, user_id: str):
        """Return a user's storage usage and effective quota/override."""
        check_host_restriction(request)
        require_admin_permission(request, "users.read")

        from src.core.storage_quota import get_manager

        try:
            uid = self._parse_user_id(user_id)
            manager = get_manager(self._get_db())
            # The status snapshot already reads the override row; asking it to
            # include the audit fields avoids a second identical SELECT.
            status = manager.get_status(uid, include_override=True)
            # The override note is admin-supplied free text stored verbatim in
            # the quota row. Write-time bounds cannot clean historical rows,
            # so scrub pasted credentials on read before an authorized reviewer
            # sees them through this GET.
            override = status.get("override")
            if isinstance(override, dict) and isinstance(override.get("note"), str):
                override["note"] = redact_secrets(override["note"])
            return {
                "user_id": str(uid),
                **status,
            }
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def update_user_storage(self, request: Request, user_id: str, update: dict):
        """Set or clear an administrator storage-quota override."""
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.storage")

        from src.core.storage_quota import get_manager

        try:
            uid = self._parse_user_id(user_id)
            manager = get_manager(self._get_db())
            unlimited = False
            limit_bytes = None
            if update.get("clear"):
                status = manager.clear_override(uid, include_override=True)
            else:
                unlimited = bool(update.get("unlimited"))
                limit_bytes = update.get("limit_bytes")
                if not unlimited:
                    if not isinstance(limit_bytes, (int, str)):
                        raise HTTPException(
                            status_code=400,
                            detail={
                                "error": {
                                    "code": 400,
                                    "message": "limit_bytes must be a non-negative integer",
                                }
                            },
                        )
                    try:
                        limit_bytes = int(limit_bytes)
                    except ValueError:
                        raise HTTPException(
                            status_code=400,
                            detail={
                                "error": {
                                    "code": 400,
                                    "message": "limit_bytes must be a non-negative integer",
                                }
                            },
                        )
                    if limit_bytes < 0:
                        raise HTTPException(
                            status_code=400,
                            detail={
                                "error": {
                                    "code": 400,
                                    "message": "limit_bytes must be non-negative",
                                }
                            },
                        )
                note = update.get("note")
                if note is not None and not isinstance(note, str):
                    raise HTTPException(
                        status_code=400,
                        detail={
                            "error": {
                                "code": 400,
                                "message": "note must be a string",
                            }
                        },
                    )
                if isinstance(note, str) and len(note) > 500:
                    raise HTTPException(
                        status_code=400,
                        detail={
                            "error": {
                                "code": 400,
                                "message": "note must be at most 500 characters",
                            }
                        },
                    )
                status = manager.set_override(
                    uid,
                    limit_bytes=limit_bytes,
                    unlimited=unlimited,
                    note=note,
                    updated_by=admin_id,
                    include_override=True,
                )
            # A quota override changes the target account's effective storage
            # limit, so record actor/action/target. The admin-supplied note is
            # free text that may contain a credential and is deliberately not
            # forwarded to the audit sink.
            log_admin_mutation(
                request,
                admin_id,
                "user.storage.update",
                "user",
                uid,
                {"cleared": True}
                if update.get("clear")
                else {"unlimited": unlimited, "limit_bytes": limit_bytes},
            )
            return {
                "success": True,
                "user_id": str(uid),
                **status,
            }
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def update_user_tier(
        self, request: Request, user_id: str, update: UserTierUpdate
    ):
        """
        Change the account tier (e.g., standard, premium) for a user.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.tier")

        try:
            uid = self._parse_user_id(user_id)
            if not admin.update_user_tier(uid, update.tier):
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "User not found"}},
                )

            try:
                from src.utils.system_alerts import record_system_alert

                record_system_alert(
                    "tier_changed",
                    {
                        "user_id": str(uid),
                        "new_tier": update.tier,
                        "changed_by": str(admin_id),
                    },
                    source="admin",
                    severity="info",
                    target_path=f"#user-{uid}",
                )
            except Exception as alert_error:
                import utils.logger as logger

                logger.debug(f"admin user management alert failed: {alert_error}")

            # A tier change alters the target's entitlements/account state. The
            # system alert above is a best-effort dashboard notification, not a
            # queryable admin audit row. Route the audit through the shared
            # privileged sink so the row is forced to the DB audit table even with
            # DB logging disabled, and stale request-scoped admin authorization
            # snapshots are dropped just like for other privilege mutations.
            log_admin_mutation(
                request,
                admin_id,
                "user.tier.update",
                "user",
                uid,
                {"new_tier": update.tier},
            )

            return SuccessResponse(
                success=True, message="User tier updated successfully"
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def add_user_badge(self, request: Request, user_id: str, badge: str):
        """
        Assign a specific badge to a user's profile.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.badges")

        try:
            uid = self._parse_user_id(user_id)
            badges = admin.add_user_badge(uid, badge, admin_id)
            if badges is None:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "User not found"}},
                )
            log_admin_mutation(
                request,
                admin_id,
                "user.badge.add",
                "user",
                uid,
                {"badge": badge},
            )
            return UserBadgeUpdateResponse(success=True, badges=badges)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def remove_user_badge(self, request: Request, user_id: str, badge: str):
        """
        Remove a badge from a user's profile.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.badges")

        try:
            uid = self._parse_user_id(user_id)
            badges = admin.remove_user_badge(uid, badge, admin_id)
            if badges is None:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "User not found"}},
                )
            log_admin_mutation(
                request,
                admin_id,
                "user.badge.remove",
                "user",
                uid,
                {"badge": badge},
            )
            return UserBadgeUpdateResponse(success=True, badges=badges)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def get_user_notes(self, request: Request, user_id: str):
        """
        Retrieve internal administrator notes for a specific user.
        """
        check_host_restriction(request)
        require_admin_permission(request, "users.notes")

        try:
            uid = self._parse_user_id(user_id)
            notes = admin.get_user_notes(uid)
            # Stored admin free text. Write-time scrubbing cannot clean rows
            # written before it landed, so redact on read to keep a historical
            # credential from reaching an authorized reviewer.
            return UserNotesResponse(user_id=user_id, notes=redact_secrets(notes))
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )

    async def update_user_notes(
        self, request: Request, user_id: str, body: UserNotesUpdate
    ):
        """
        Update the internal administrator notes for a user.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.notes")

        try:
            uid = self._parse_user_id(user_id)
            admin.save_user_notes(uid, body.notes, admin_id)
            # The notes body is admin free text and may carry a credential;
            # only actor, action and target are recorded.
            log_admin_mutation(
                request,
                admin_id,
                "user.notes.update",
                "user",
                uid,
            )
            return SuccessResponse(
                success=True, message="User notes saved successfully"
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid user ID"}},
            )
