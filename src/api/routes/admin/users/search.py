"""
Search mixin - User search and scheduled deletions endpoints.
"""

import time
from fastapi import Query, Request, HTTPException

from src.api.schemas.admin import (
    UserSearchListResponse,
    UserSearchResponse,
    ScheduledDeletionListResponse,
    ScheduledDeletionResponse,
)
from ..utils import check_host_restriction, require_admin_permission
from .._audit import log_admin_mutation
from .base import AdminUsersRouterProtocol
import utils.logger as logger


class SearchMixin(AdminUsersRouterProtocol):
    async def admin_user_search(
        self,
        request: Request,
        q: str = Query(..., max_length=256),
        limit: int = Query(20, ge=1, le=200),
        offset: int = Query(0, ge=0, le=1000000),
    ):
        """
        Search for users based on a query string.

        Supports matching by username or email and provides paginated results.
        """
        check_host_restriction(request)
        admin_id = require_admin_permission(request, "users.read")

        from src.core import admin

        try:
            users_data = admin.search_users(q, limit, offset)

            # SECURITY: this endpoint returns sensitive fields (email, tier,
            # badges, deletion state). Record the server-authoritative actor
            # together with the query so the access is auditable; never trust
            # a client-supplied identity for the actor.
            log_admin_mutation(
                request,
                admin_id,
                "user.search",
                "user",
                details={"query": q, "limit": limit, "offset": offset},
            )

            return UserSearchListResponse(
                users=[
                    UserSearchResponse(
                        id=str(u.id),
                        username=u.username,
                        email=u.email,
                        tier=u.tier,
                        badges=u.badges,
                        created_at=u.created_at,
                        deletion_status=u.deletion_status,
                        deletion_at=u.deletion_at,
                    )
                    for u in users_data
                ]
            )
        except Exception as e:
            logger.error(f"User search error: {e}", exc_info=True)
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "User search failed"}},
            )

    async def admin_list_scheduled_deletions(
        self,
        request: Request,
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0, le=1000000),
    ):
        """
        List accounts currently in the 30-day grace period for deletion.

        Bounded with ``LIMIT ? OFFSET ?``: accounts are frozen for a 30-day
        grace period and the frozen set can grow without limit, so returning
        every row in a single unbounded query was a memory/latency hazard.
        Page through it with ``limit``/``offset`` instead.
        """
        check_host_restriction(request)
        require_admin_permission(request, "users.read")

        db = self._get_db()
        grace_days = 30

        rows = db.fetch_all(
            "SELECT id, username, deletion_at FROM auth_users "
            "WHERE deletion_status = 'frozen' ORDER BY deletion_at ASC "
            "LIMIT ? OFFSET ?",
            (limit, offset),
        )

        # Account lifecycle timestamps are stored in milliseconds. Keep all
        # calculations in that unit and support both database row adapters.
        now_ms = int(time.time() * 1000)
        grace_ms = grace_days * 86400 * 1000
        deletions = []
        for row in rows:
            if isinstance(row, dict):
                user_id = row["id"]
                username = row["username"]
                deletion_at = row["deletion_at"]
            else:
                user_id, username, deletion_at = row[0], row[1], row[2]
            if deletion_at is None:
                logger.warning(f"User {user_id} has frozen status but no deletion_at")
                continue
            scheduled_at = deletion_at - grace_ms
            days_left = max(0, (deletion_at - now_ms) // (86400 * 1000))

            logger.info(
                f"Scheduled deletion: user={username}, deletion_at={deletion_at}, scheduled_at={scheduled_at}, days_left={days_left}"
            )

            deletions.append(
                ScheduledDeletionResponse(
                    user_id=str(user_id),
                    username=username,
                    scheduled_at=scheduled_at,
                    deletion_at=deletion_at,
                    days_left=days_left,
                )
            )

        return ScheduledDeletionListResponse(deletions=deletions)
