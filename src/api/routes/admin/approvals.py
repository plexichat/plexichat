"""
Admin approval workflow routes.
"""

from fastapi import APIRouter, Request, HTTPException, Query
from starlette.responses import Response
from src.api.schemas.common import (
    ErrorResponse,
    SnowflakeID,
    SnowflakeIDParam,
    SuccessResponse,
)
from .utils import (
    check_host_restriction,
    require_admin_permission,
)
from typing import Optional, List
from pydantic import BaseModel, Field
from src.core.security.hardening.text import strip_control_characters
from src.core.telemetry.scrubbing import redact_secrets
import json
import time

router = APIRouter()


def _parse_approved_by(raw) -> List[int]:
    """Normalize the stored ``approved_by`` value into a list of admin ids.

    Rows written before the JSON-list migration may hold a CSV string
    (``"12,45"``), a bare integer (SQLite dynamic typing on the INTEGER
    column), or NULL. New rows store a JSON array of ints.
    """
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        values = list(raw)
    else:
        text = str(raw).strip()
        if not text or text == "[]":
            return []
        if text.startswith("["):
            try:
                values = json.loads(text)
            except ValueError:
                values = [p.strip("[] \"'") for p in text.split(",")]
        else:
            values = text.split(",")
    ids: List[int] = []
    for value in values:
        try:
            ids.append(int(str(value).strip()))
        except (TypeError, ValueError):
            continue
    return ids


def _safe_text(value):
    """Normalise a stored free-text approval column before it reaches a client.

    ``action_type``, ``target_type``, ``action_details``, ``status`` and
    ``rejection_reason`` in ``admin_approvals`` (and ``comment`` in
    ``admin_approval_comments``) are admin-supplied free text. The write path
    already strips control characters from ``target_type`` before it reaches
    the single-line audit sink, but the read paths returned those same stored
    columns verbatim. A C0/C1, line-separator or bidi character can therefore
    forge a row in an admin client or split a downstream parser. Normalise at
    the single read boundary used by both the dict-row and tuple-row branches.
    ``None`` is preserved so the response shape does not change.
    """
    if value is None:
        return None
    return strip_control_characters(value)


def _serialize_approval_row(row) -> dict:
    """Serialize an ``admin_approvals`` row, stringifying snowflake ids.

    ``id`` (the approval's own snowflake), ``requested_by`` and ``rejected_by``
    (admin ids) are 64-bit snowflakes; served as JSON numbers a JS Number
    rounds them above 2^53. ``approved_by`` is stored as a JSON-encoded string
    of admin ids, so it is already a string. ``action_details`` and
    ``rejection_reason`` are attacker-supplied free text stored verbatim; scrub
    them on read so a historical row with a pasted credential cannot leak to an
    authorized reviewer.
    """

    def get(key, index):
        if isinstance(row, dict):
            return row.get(key)
        return row[index] if len(row) > index else None

    requested_by = get("requested_by", 1)
    target_id = get("target_id", 4)
    rejected_by = get("rejected_by", 10)
    return {
        "id": str(get("id", 0)),
        "requested_by": str(requested_by) if requested_by is not None else None,
        "action_type": _safe_text(get("action_type", 2)),
        "target_type": _safe_text(get("target_type", 3)),
        "target_id": str(target_id) if target_id is not None else None,
        "action_details": redact_secrets(_safe_text(get("action_details", 5))),
        "status": _safe_text(get("status", 6)),
        "required_approvals": get("required_approvals", 7),
        "current_approvals": get("current_approvals", 8),
        "approved_by": get("approved_by", 9),
        "rejected_by": str(rejected_by) if rejected_by is not None else None,
        "rejection_reason": redact_secrets(_safe_text(get("rejection_reason", 11))),
        "expires_at": get("expires_at", 12),
        "created_at": get("created_at", 13),
        "updated_at": get("updated_at", 14),
    }


class ApprovalRequest(BaseModel):
    """Request to create an approval request."""

    action_type: str = Field(..., max_length=100)
    target_type: Optional[str] = Field(None, max_length=50)
    target_id: Optional[SnowflakeID] = None
    action_details: Optional[str] = Field(None, max_length=1000)


class ApprovalDecision(BaseModel):
    """Request to approve or reject an approval request."""

    decision: str = Field(..., pattern="^(approve|reject)$")
    reason: Optional[str] = Field(None, max_length=500)


class ApprovalComment(BaseModel):
    """Add a comment to an approval request."""

    comment: str = Field(..., min_length=1, max_length=1000)


@router.get(
    "/approvals",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
    },
)
async def list_approvals(
    request: Request,
    status: Optional[str] = Query(None, max_length=32),
    action_type: Optional[str] = Query(None, max_length=64),
    # SECURITY: the approval table is attacker-growable (any admin.approvals
    # holder may file requests) and every row is serialized into the response.
    # Bound both the page size and how far it may paginate so one call can never
    # turn into an unbounded allocation / render pass.
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    """
    List approval requests with optional filtering.

    The fully rendered response is cached briefly (db-scoped, gates first);
    approval mutations invalidate it so a stale status is never observed.
    """
    check_host_restriction(request)
    require_admin_permission(request, "admin.approvals")

    import src.api as api
    from src.core.admin.read_cache import get_or_render, _render_json

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    def _render() -> bytes:
        # Build query with filters
        query = """
            SELECT id, requested_by, action_type, target_type, target_id, action_details,
                   status, required_approvals, current_approvals, approved_by, rejected_by,
                   rejection_reason, expires_at, created_at, updated_at
            FROM admin_approvals
            WHERE 1=1
        """
        params = []

        if status:
            query += " AND status = ?"
            params.append(status)

        if action_type:
            query += " AND action_type = ?"
            params.append(action_type)

        # Bound the scan AND the response; the filters stay bound parameters.
        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend((limit, offset))

        rows = db.fetch_all(query, params)
        return _render_json(
            {"approvals": [_serialize_approval_row(row) for row in rows]}
        )

    body = get_or_render("approvals", (status, action_type, limit, offset), _render)
    return Response(content=body, media_type="application/json")


@router.get(
    "/approvals/{approval_id}",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Approval request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_approval(request: Request, approval_id: SnowflakeIDParam):
    """
    Get details of a specific approval request.
    """
    check_host_restriction(request)
    require_admin_permission(request, "admin.approvals")

    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    row = db.fetch_one(
        """
        SELECT id, requested_by, action_type, target_type, target_id, action_details, 
               status, required_approvals, current_approvals, approved_by, rejected_by, 
               rejection_reason, expires_at, created_at, updated_at
        FROM admin_approvals
        WHERE id = ?
    """,
        (approval_id,),
    )

    if not row:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Approval request not found"}},
        )

    return _serialize_approval_row(row)


@router.post(
    "/approvals/request",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def request_approval(request: Request, approval_data: ApprovalRequest):
    """
    Create a new approval request for a sensitive action.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.approvals")

    # Check if action requires approval
    import utils.config as config

    from src.core.admin.permissions import (
        APPROVAL_REQUIRED_ACTIONS,
        is_approval_required_action,
    )

    admin_config = config.get("admin_ui", {})
    approval_config = admin_config.get("approval_workflows", {})

    canonical_action = approval_data.action_type in APPROVAL_REQUIRED_ACTIONS

    if not approval_config.get("enabled", False) and not canonical_action:
        # If approval workflows are disabled, action can proceed directly.
        return SuccessResponse(success=True, message="Approval workflows disabled")

    if not is_approval_required_action(approval_data.action_type, approval_config):
        # Action doesn't require approval
        return SuccessResponse(success=True, message="Action does not require approval")

    # Resolve the database once for both the bypass check and the insert,
    # instead of calling get_db() (and repeating the availability check)
    # twice on the same request.
    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    # Check for single admin bypass
    single_admin_bypass = approval_config.get("single_admin_bypass", True)
    if single_admin_bypass:
        admin_count = db.fetch_one("SELECT COUNT(*) as count FROM admin_users")
        count = (
            admin_count["count"] if isinstance(admin_count, dict) else admin_count[0]
        )

        if count == 1:
            return SuccessResponse(success=True, message="Single admin bypass")

    # Create approval request (db resolved above)
    from src.utils.encryption import generate_snowflake_id

    now = int(time.time() * 1000)
    approval_id = generate_snowflake_id()

    # Calculate expiration
    approval_timeout_hours = approval_config.get("approval_timeout_hours", 48)
    expires_at = now + (approval_timeout_hours * 3600 * 1000)

    required_approvals = approval_config.get("approval_required_admins", 2)

    db.execute(
        """
        INSERT INTO admin_approvals 
        (id, requested_by, action_type, target_type, target_id, action_details, 
         status, required_approvals, current_approvals, expires_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, 0, ?, ?, ?)
    """,
        (
            approval_id,
            admin_id,
            approval_data.action_type,
            approval_data.target_type,
            int(approval_data.target_id) if approval_data.target_id else None,
            approval_data.action_details,
            required_approvals,
            expires_at,
            now,
            now,
        ),
    )

    # The approval list response is cached briefly; a new row must be visible
    # immediately.
    from src.core.admin.read_cache import invalidate_approval_caches

    invalidate_approval_caches()

    from src.core.admin.permissions import log_admin_action

    # SECURITY: ``target_type`` is caller-controlled and AdminLogger copies it
    # verbatim into a single-line audit log message. Embedded CR/LF (or other
    # C0/DEL controls) would let an admin with only the ``admin.approvals``
    # scope forge extra audit lines and obscure the real actor. Strip controls
    # before the value reaches the logger; the stored request row keeps the
    # original value, so this only affects the audit representation.
    audit_target_type = strip_control_characters(approval_data.target_type) or "system"

    log_admin_action(
        db,
        admin_id,
        "approval.request",
        audit_target_type,
        int(approval_data.target_id) if approval_data.target_id else 0,
        {"action_type": approval_data.action_type, "approval_id": str(approval_id)},
        request.client.host if request.client else "unknown",
    )

    # Record as a system alert for the Alerts tab.
    try:
        from src.utils.system_alerts import record_system_alert

        record_system_alert(
            "approval_requested",
            {
                "approval_id": str(approval_id),
                "action_type": approval_data.action_type,
                "requested_by": str(admin_id),
            },
            source="approvals",
            severity="info",
            target_path=f"#approval-{approval_id}",
        )
    except Exception as notify_error:
        # The approval itself is already recorded; the alert is advisory.
        import utils.logger as logger

        logger.debug(f"approval notification failed: {notify_error}")

    return SuccessResponse(
        success=True, message=f"Approval request created: {approval_id}"
    )


@router.post(
    "/approvals/{approval_id}/approve",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Approval request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def approve_request(request: Request, approval_id: SnowflakeIDParam):
    """
    Approve an approval request.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.approvals")

    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    max_vote_attempts = 5
    new_status = "pending"
    new_current_approvals = 0
    for _ in range(max_vote_attempts):
        # Get approval request
        approval = db.fetch_one(
            """
            SELECT id, requested_by, status, current_approvals, required_approvals, approved_by, expires_at
            FROM admin_approvals
            WHERE id = ?
        """,
            (approval_id,),
        )

        if not approval:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {"code": 404, "message": "Approval request not found"}
                },
            )

        if isinstance(approval, dict):
            status = approval["status"]
            current_approvals = approval["current_approvals"]
            required_approvals = approval["required_approvals"]
            requested_by = approval["requested_by"]
            raw_approved_by = approval["approved_by"]
            expires_at = approval.get("expires_at")
        else:
            status = approval[2]
            current_approvals = approval[3]
            required_approvals = approval[4]
            requested_by = approval[1]
            raw_approved_by = approval[5]
            expires_at = approval[6] if len(approval) > 6 else None

        # Check if admin is the requester (self-approval not allowed)
        if admin_id == requested_by:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {"code": 403, "message": "Cannot approve your own request"}
                },
            )

        # Check if approval is still pending and within its configured
        # lifetime. Expired requests cannot be used to authorize actions.
        if expires_at is not None and int(expires_at) <= int(time.time() * 1000):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {"code": 400, "message": "Approval request has expired"}
                },
            )
        if status != "pending":
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": f"Approval request is {status}, cannot approve",
                    }
                },
            )

        approved_by_list = _parse_approved_by(raw_approved_by)

        # SECURITY: exact-membership duplicate check. The previous substring
        # test (``str(admin_id) in approved_by_str``) told admin 12 they had
        # already voted whenever admin 112 had.
        if admin_id in approved_by_list:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": "Already approved by this admin",
                    }
                },
            )

        now = int(time.time() * 1000)

        # Record the vote as a JSON list of admin ids.
        approved_by_list.append(admin_id)
        new_approved_by = json.dumps(approved_by_list)

        # SECURITY: single conditional UPDATE makes the increment atomic.
        # The CAS guard on ``approved_by`` detects a concurrent voter that
        # read the same snapshot; on rowcount 0 we re-read and retry rather
        # than clobbering their vote or over-counting consensus. The expiry
        # guard is part of the same atomic write: the read-side expiry check
        # above is only advisory, so without it a request that expires between
        # our SELECT and this UPDATE could still be flipped to 'approved'.
        cursor = db.execute(
            """
            UPDATE admin_approvals
            SET current_approvals = current_approvals + 1,
                approved_by = ?,
                status = CASE
                    WHEN current_approvals + 1 >= required_approvals THEN 'approved'
                    ELSE 'pending'
                END,
                updated_at = ?
            WHERE id = ?
              AND status = 'pending'
              AND (expires_at IS NULL OR expires_at > ?)
              AND (
                    approved_by = ?
                    OR (approved_by IS NULL AND CAST(? AS TEXT) IS NULL)
                  )
        """,
            (
                new_approved_by,
                now,
                approval_id,
                now,
                raw_approved_by,
                raw_approved_by,
            ),
        )

        if getattr(cursor, "rowcount", 0) > 0:
            break

        # Lost the race: another vote or a status transition landed first.
        continue
    else:
        raise HTTPException(
            status_code=409,
            detail={
                "error": {
                    "code": 409,
                    "message": "Approval request changed concurrently, retry",
                }
            },
        )

    # A successful vote changes the row's status/count; refresh the cached list.
    from src.core.admin.read_cache import invalidate_approval_caches

    invalidate_approval_caches()

    # The conditional UPDATE is the single source of truth for this vote:
    # its CAS guard on ``approved_by`` guarantees no other vote landed between
    # our read and the write, so the row we already fetched determines the new
    # count and status. Re-reading them with a second SELECT was a redundant
    # round trip. (These values only feed the advisory audit log/alert; the
    # HTTP response is unchanged.)
    new_current_approvals = current_approvals + 1
    new_status = (
        "approved" if new_current_approvals >= required_approvals else "pending"
    )

    from src.core.admin.permissions import log_admin_action

    log_admin_action(
        db,
        admin_id,
        "approval.approve",
        "approval",
        approval_id,
        {
            "current_approvals": new_current_approvals,
            "required_approvals": required_approvals,
            "approval_id": str(approval_id),
        },
        request.client.host if request.client else "unknown",
    )

    # Record as a system alert for the Alerts tab.
    # Only emit "approval_approved" when the threshold is reached;
    # intermediate votes use "approval_voted".
    try:
        from src.utils.system_alerts import record_system_alert

        if new_status == "approved":
            record_system_alert(
                "approval_approved",
                {
                    "approval_id": str(approval_id),
                    "approved_by": str(admin_id),
                    "current_approvals": new_current_approvals,
                    "required_approvals": required_approvals,
                },
                source="approvals",
                severity="info",
                target_path=f"#approval-{approval_id}",
            )
        else:
            record_system_alert(
                "approval_voted",
                {
                    "approval_id": str(approval_id),
                    "voted_by": str(admin_id),
                    "current_approvals": new_current_approvals,
                    "required_approvals": required_approvals,
                },
                source="approvals",
                severity="info",
                target_path=f"#approval-{approval_id}",
            )
    except Exception as notify_error:
        import utils.logger as logger

        logger.debug(f"approval notification failed: {notify_error}")

    return SuccessResponse(success=True, message="Approval recorded")


@router.post(
    "/approvals/{approval_id}/reject",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Approval request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def reject_request(
    request: Request,
    approval_id: SnowflakeIDParam,
    decision: ApprovalDecision,
):
    """
    Reject an approval request.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.approvals")

    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    now = int(time.time() * 1000)

    # Single conditional UPDATE is the fast path: reject only while the
    # approval is still pending and unexpired. The previous implementation
    # spent a read round trip on every successful reject; on the rare failure
    # path we do one diagnostic read to reproduce the exact 400/404 error.
    cursor = db.execute(
        """
        UPDATE admin_approvals
        SET status = 'rejected', rejected_by = ?, rejection_reason = ?, updated_at = ?
        WHERE id = ?
          AND status = 'pending'
          AND (expires_at IS NULL OR expires_at > ?)
    """,
        (admin_id, decision.reason, now, approval_id, now),
    )

    if getattr(cursor, "rowcount", 0) <= 0:
        approval = db.fetch_one(
            "SELECT status, expires_at FROM admin_approvals WHERE id = ?",
            (approval_id,),
        )
        if not approval:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": {"code": 404, "message": "Approval request not found"}
                },
            )

        if isinstance(approval, dict):
            status = approval["status"]
            expires_at = approval.get("expires_at")
        else:
            status = approval[1]
            expires_at = approval[2] if len(approval) > 2 else None

        if expires_at is not None and int(expires_at) <= now:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {"code": 400, "message": "Approval request has expired"}
                },
            )

        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": f"Approval request is {status}, cannot reject",
                }
            },
        )

    # The row moved to 'rejected'; refresh the cached list.
    from src.core.admin.read_cache import invalidate_approval_caches

    invalidate_approval_caches()

    from src.core.admin.permissions import log_admin_action

    log_admin_action(
        db,
        admin_id,
        "approval.reject",
        "approval",
        approval_id,
        {"reason": decision.reason, "approval_id": str(approval_id)},
        request.client.host if request.client else "unknown",
    )

    # Record as a system alert for the Alerts tab.
    try:
        from src.utils.system_alerts import record_system_alert

        record_system_alert(
            "approval_rejected",
            {
                "approval_id": str(approval_id),
                "rejected_by": str(admin_id),
                "reason": decision.reason,
            },
            source="approvals",
            severity="warning",
            target_path=f"#approval-{approval_id}",
        )
    except Exception as notify_error:
        # The approval itself is already recorded; the alert is advisory.
        import utils.logger as logger

        logger.debug(f"approval notification failed: {notify_error}")

    return SuccessResponse(success=True, message="Approval request rejected")


@router.delete(
    "/approvals/{approval_id}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Approval request not found"},
        409: {"model": ErrorResponse, "description": "Approval changed concurrently"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def cancel_approval(request: Request, approval_id: SnowflakeIDParam):
    """
    Cancel a pending approval request. Only the requester or a super admin can cancel.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.approvals")

    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    approval = db.fetch_one(
        """
        SELECT id, status, requested_by, expires_at
        FROM admin_approvals
        WHERE id = ?
    """,
        (approval_id,),
    )

    if not approval:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Approval request not found"}},
        )

    if isinstance(approval, dict):
        status = approval["status"]
        requested_by = approval["requested_by"]
    else:
        status = approval[1]
        requested_by = approval[2]

    if status != "pending":
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": f"Approval request is {status}, cannot cancel",
                }
            },
        )

    # Only the requester or super admin can cancel
    if admin_id != requested_by:
        from src.core.admin.permissions import check_permission

        perm = check_permission(admin_id, "*", db)
        if not perm.has_permission:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Only the requester or a super admin can cancel this request",
                    }
                },
            )

    # SECURITY: the check above samples the authority predicate (requester
    # ownership OR super-admin scope) from a read snapshot. The super-admin
    # decision is derived from the actor's assigned roles, so a concurrent
    # demotion in the gate->write window used to let a former super admin
    # cancel somebody else's approval using the stale grant. The conditional
    # UPDATE below re-asserts that exact predicate in its WHERE: the ownership
    # half is recomputed from the row being written and the super-admin half
    # from the authoritative role tables *as the write executes*. A lost race
    # matches zero rows, so the existing rowcount guard denies with 409 before
    # any cache invalidation, audit row or alert side effect. Fixed SQL text;
    # the actor id is a bound parameter.
    authority_guard_sql = (
        " AND (CAST(? AS BIGINT) = requested_by "
        "OR EXISTS (SELECT 1 FROM admin_roles car "
        "JOIN admin_role_assignments caa ON caa.role_id = car.id "
        "WHERE caa.admin_id = CAST(? AS BIGINT) "
        "AND (car.permissions LIKE '%\"*\":true%' "
        "OR car.permissions LIKE '%\"*\": true%')))"
    )
    authority_guard_params = (admin_id, admin_id)

    now = int(time.time() * 1000)

    # SECURITY: the SELECT above is only an advisory check. Without a guard on
    # the write, a concurrent approve/reject (or a second cancel) could move the
    # row out of 'pending' between our read and this UPDATE, and we would then
    # silently clobber that decision back to 'cancelled'. Make the transition a
    # compare-and-swap on the exact status we observed so a stale cancel can
    # never overwrite a newer state.
    cursor = db.execute(
        "UPDATE admin_approvals "
        "SET status = 'cancelled', updated_at = ? "
        "WHERE id = ? AND status = 'pending'"
        + authority_guard_sql,
        (now, approval_id, *authority_guard_params),
    )
    if getattr(cursor, "rowcount", 0) <= 0:
        raise HTTPException(
            status_code=409,
            detail={
                "error": {
                    "code": 409,
                    "message": "Approval request changed concurrently, retry",
                }
            },
        )

    # The row moved to 'cancelled'; refresh the cached list.
    from src.core.admin.read_cache import invalidate_approval_caches

    invalidate_approval_caches()

    from src.core.admin.permissions import log_admin_action

    log_admin_action(
        db,
        admin_id,
        "approval.cancel",
        "approval",
        approval_id,
        {"action": "cancel", "approval_id": str(approval_id)},
        request.client.host if request.client else "unknown",
    )

    return SuccessResponse(success=True, message="Approval request cancelled")


class ApprovalCommentModel(BaseModel):
    """Comment content for an approval request."""

    comment: str = Field(..., min_length=1, max_length=1000)


@router.post(
    "/approvals/{approval_id}/comments",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Approval request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def add_approval_comment(
    request: Request,
    approval_id: SnowflakeIDParam,
    body: ApprovalCommentModel,
):
    """
    Add a comment to an approval request for discussion.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.approvals")

    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    from src.utils.encryption import generate_snowflake_id

    now = int(time.time() * 1000)
    comment_id = generate_snowflake_id()

    # Fold the former standalone "approval exists" SELECT into the INSERT:
    # the SELECT ... WHERE guard inserts only when the parent approval exists,
    # so a rowcount of 0 means the approval was not found (404). This removes
    # one read round trip on the common path while preserving the 404.
    cursor = db.execute(
        """
        INSERT INTO admin_approval_comments (id, approval_id, admin_id, comment, created_at)
        SELECT ?, ?, ?, ?, ?
        FROM admin_approvals
        WHERE id = ?
    """,
        (comment_id, approval_id, admin_id, body.comment, now, approval_id),
    )

    if getattr(cursor, "rowcount", 0) <= 0:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Approval request not found"}},
        )

    from src.core.admin.permissions import log_admin_action

    log_admin_action(
        db,
        admin_id,
        "approval.comment",
        "approval",
        approval_id,
        {"comment": body.comment[:100], "approval_id": str(approval_id)},
        request.client.host if request.client else "unknown",
    )

    return SuccessResponse(success=True, message="Comment added")


@router.get(
    "/approvals/{approval_id}/comments",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Approval request not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_approval_comments(
    request: Request,
    approval_id: SnowflakeIDParam,
    # SECURITY: an approval's comment thread is unbounded (each comment is up
    # to 1000 chars and any admin.approvals holder may post many). Serving the
    # whole thread in one query let a single admin exhaust worker memory and
    # stall the process. Bound both the page size and how far it may paginate.
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    """
    Get a bounded page of comments for an approval request.
    """
    check_host_restriction(request)
    require_admin_permission(request, "admin.approvals")

    import src.api as api

    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )

    comments = db.fetch_all(
        """
        SELECT id, approval_id, admin_id, comment, created_at
        FROM admin_approval_comments
        WHERE approval_id = ?
        ORDER BY created_at ASC
        LIMIT ? OFFSET ?
    """,
        (approval_id, limit, offset),
    )

    # The echoed approval id, each comment's own snowflake id, and its author
    # admin id must all be strings for the same 2^53 reason.  Comments are
    # attacker-supplied free text stored verbatim; scrub on read so a historical
    # row with a pasted credential cannot leak to an authorized reviewer.
    return {
        "approval_id": str(approval_id),
        "comments": [
            {
                "id": str(c["id"]),
                "admin_id": str(c["admin_id"]) if c["admin_id"] is not None else None,
                "comment": redact_secrets(_safe_text(c["comment"])),
                "created_at": c["created_at"],
            }
            for c in comments
        ],
    }
