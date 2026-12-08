"""
Admin moderation and content review routes.
"""

from fastapi import APIRouter, Query, Request, HTTPException
from typing import List, Optional, Dict, Any, cast
from src.api.schemas.admin import (
    HashReportResponse,
    HashReportCountsResponse,
    HashReportReviewRequest,
    HashReportReviewResponse,
    MessageReportResponse,
    UserReportResponse,
    ModerationReportCountsResponse,
    ModerationReportReviewRequest,
    ModerationReportReviewResponse,
    BlockedHashResponse,
    ManualBlockHashRequest,
    BlockHashResponse,
    BlockedUserResponse,
    BlockUserRequest,
    BlockUserResponse,
    AutomodRuleResponse,
    AutomodRuleCreateRequest,
    AutomodRuleUpdateRequest,
    AutomodRuleAction,
    AutomodConfigResponse,
    AutomodConfigUpdateRequest,
)
from src.api.schemas.admin.automod import ActionTypeValue
from src.api.schemas.common import (
    ErrorResponse,
    SnowflakeIDParam,
    SuccessResponse,
)
from .utils import (
    check_host_restriction,
    # Kept for existing test doubles that patch this module attribute; every
    # read route now uses the combined scope gate instead of auth-only access.
    get_admin_from_token,  # noqa: F401
    require_admin_permission,
)
from ._summary_cache import get_or_compute
from ._audit import log_admin_mutation
from src.core.security.hardening.text import strip_control_characters
from src.core.telemetry.scrubbing import redact_secrets
from src.core.security.hardening import HardeningViolation, parse_id
import src.api as api
import utils.logger as logger
import utils.config as config

router = APIRouter()

# Short window for the read-only moderator queue/count summaries.  The scope
# gate runs before the cache is read, so a cached page is never served to a
# caller without the matching read scope.
_REPORTS_TTL_SECONDS = 2.0

# Free-text columns served by the moderator report list.  Write-time scrubbing
# only protects rows written after it landed; an older row can still carry a
# pasted credential.  Redact these fields on read so a historical row cannot
# leak a secret to an authorized reviewer.
_REPORT_TEXT_FIELDS = (
    "reason",
    "category",
    "details",
    "message_content",
    "admin_notes",
    "resolution",
    # The enhanced pipeline stores evidence links as JSON in
    # ``reports.evidence_ids``. Submission rejects credentials in a URL
    # authority but a token in a query string survives validation; the
    # detail read already redacts these columns, while this moderator list
    # served the same rows verbatim. Apply the same read-time guard here so a
    # pasted credential in a legacy row cannot reach any reports.read admin.
    # ``evidence_urls`` is included for parity with the detail read and the
    # legacy message/user report tables.
    "evidence_ids",
    "evidence_urls",
)

# Free-text columns on the legacy message/user report rows served by the
# Pydantic serializers below. These rows predate write-time scrubbing, so the
# same read-time guard used for the enhanced ``reports`` table is applied to
# each of them here before they reach an authorized reviewer.
_MESSAGE_REPORT_TEXT_FIELDS = (
    "reason",
    "category",
    "details",
    "message_content",
    "admin_notes",
    "action_taken",
)


def _audit_automod_rule_denial(request: Request, action: str, reason: str) -> None:
    """Record a refused automod rule edit in the forced DB audit sink.

    A caller without ``admin.moderation.rules`` used to receive a uniform
    401/403 with no operator-trail row, while every successful rule edit writes
    a ``moderation.rule.update`` row through the shared audit sink. Emit one
    failed row with a single fixed reason: never the submitted rule name,
    config or actions, the caller's free-text reason, or a raw client IP, and a
    failed audit write must never turn the refusal into a 500.
    """
    try:
        from src.core.admin.permissions import log_admin_action
        from .utils import get_admin_from_token
        import src.api as api

        try:
            db = api.get_db()
        except Exception:
            db = None
        try:
            admin_id = get_admin_from_token(request)
        except Exception:
            admin_id = None
        log_admin_action(
            db,
            # Ungated denials still get an audit row; 0 marks "no resolvable
            # admin" without dropping the record.
            admin_id or 0,
            action,
            "automod_rule",
            None,
            {"reason": reason},
            status="failed",
        )
    except Exception:
        logger.warning("Failed to record automod rule denial audit", exc_info=True)


def _scrub_report_item(item: Dict[str, Any]) -> None:
    """Redact secrets in one report row's free-text fields, in place."""
    for field in _REPORT_TEXT_FIELDS:
        if field in item:
            item[field] = redact_secrets(item[field])


# A page of reports references several user ids per row (reporter, reported
# user, assignee, reviewer). Resolving those with one ``SELECT ... WHERE id = ?``
# per report is the classic N+1 read. Bind at most this many ids per ``IN``
# statement so a large page costs a bounded number of round trips and never
# trips SQLite/Postgres parameter ceilings.
_BULK_USER_ID_CHUNK_SIZE = 500


def _iter_id_chunks(ids: List[int]):
    """Yield ``ids`` in bounded slices for ``IN (?, ...)`` binding."""
    for start in range(0, len(ids), _BULK_USER_ID_CHUNK_SIZE):
        yield ids[start : start + _BULK_USER_ID_CHUNK_SIZE]


def _bulk_usernames(db, ids: List[int]) -> Dict[int, Optional[str]]:
    """Resolve ``auth_users.id -> username`` in bounded ``IN`` chunks.

    The id set is built exclusively from user ids already present on the
    *authorized* report page, so this never widens the data a caller can see:
    the ``reports.read`` scope gate has already run before this helper is
    reached. Missing/deleted users are simply absent from the mapping. Any DB
    failure is swallowed so username enrichment can never fail an otherwise
    valid report listing.
    """
    unique_ids = sorted({int(value) for value in ids if value is not None})
    if not unique_ids:
        return {}
    mapping: Dict[int, Optional[str]] = {}
    for chunk in _iter_id_chunks(unique_ids):
        try:
            placeholders = ", ".join("?" for _ in chunk)
            rows = db.fetch_all(
                f"SELECT id, username FROM auth_users WHERE id IN ({placeholders})",
                tuple(chunk),
            )
        except Exception:  # pragma: no cover - enrichment is best effort
            continue
        for row in rows or []:
            if isinstance(row, dict):
                uid = row.get("id")
                username = row.get("username")
            else:
                uid = row[0] if len(row) > 0 else None
                username = row[1] if len(row) > 1 else None
            if uid is not None:
                mapping[int(uid)] = username
    return mapping


def _enrich_report_users(db, items: List[Dict[str, Any]]) -> None:
    """Attach username fields to a report page with O(ceil(n/500)) queries.

    Mutates only the freshly-built response dicts (never the cached DB rows).
    Each field is populated only when the corresponding id column exists on the
    row, so a legacy row shape is left untouched.
    """
    fields = (
        ("reporter_id", "reporter_username"),
        ("reported_user_id", "reported_username"),
        ("assigned_to", "assigned_to_username"),
        ("reviewed_by", "reviewed_by_username"),
    )
    ids: List[int] = []
    for item in items:
        for id_key, _ in fields:
            if id_key in item and item[id_key] is not None:
                try:
                    ids.append(int(item[id_key]))
                except (TypeError, ValueError):
                    continue
    if not ids:
        return
    usernames = _bulk_usernames(db, ids)
    for item in items:
        for id_key, name_key in fields:
            raw = item.get(id_key)
            if raw is None:
                continue
            try:
                uid = int(raw)
            except (TypeError, ValueError):
                continue
            if uid in usernames:
                item[name_key] = usernames[uid]


def _safe_label(value: Any) -> Any:
    """Strip control chars from a free-text status/category label."""
    if value is None:
        return None
    return strip_control_characters(value)


def _load_target_admin_context(
    db, admin_id: int, target_user_id: int
) -> tuple[bool, int, int]:
    """Resolve everything the admin-hierarchy gate needs in ONE query.

    The old flow probed ``admin_users`` and then called ``can_manage_admin``,
    which in turn calls ``get_admin_max_position`` twice -- three round trips
    per ban/unban.  Scalar subqueries keep the same decisions while collapsing
    that to a single statement (the two position lookups are independent, so
    there is nothing to gain from sequential reads).
    """
    row = db.fetch_one(
        """
        SELECT
            EXISTS(SELECT 1 FROM admin_users WHERE id = ?) AS target_exists,
            (SELECT COALESCE(MAX(r.position), 0)
               FROM admin_roles r
               JOIN admin_role_assignments a ON r.id = a.role_id
              WHERE a.admin_id = ?) AS current_pos,
            (SELECT COALESCE(MAX(r.position), 0)
               FROM admin_roles r
               JOIN admin_role_assignments a ON r.id = a.role_id
              WHERE a.admin_id = ?) AS target_pos
        """,
        (target_user_id, admin_id, target_user_id),
    )
    if not row:
        return False, 0, 0
    if isinstance(row, dict):
        exists = row.get("target_exists", False)
        current_pos = row.get("current_pos") or 0
        target_pos = row.get("target_pos") or 0
    else:
        exists = row[0]
        current_pos = row[1] if len(row) > 1 else 0
        target_pos = row[2] if len(row) > 2 else 0
    return bool(exists), int(current_pos), int(target_pos)


def _can_manage_admin_at(
    admin_id: int, target_user_id: int, current_pos: int, target_pos: int
) -> bool:
    """Same rule as ``can_manage_admin`` but using pre-fetched positions."""
    if int(admin_id) == int(target_user_id):
        return False
    return current_pos > target_pos


def _ensure_can_target_admin(admin_id: int, target_user_id: int) -> bool:
    """Platform-wide bans must not bypass the admin hierarchy.

    If ``target_user_id`` is an admin account, the acting admin may only
    proceed when they can manage that admin per the role-position hierarchy.

    Returns True when the target is an admin account whose hierarchy was
    checked, so callers can bind the follow-up write to the same decision at
    execution time.
    """
    db = api.get_db()
    if db is None:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Database not available"}},
        )
    exists, current_pos, target_pos = _load_target_admin_context(
        db, admin_id, target_user_id
    )
    if not exists:
        return False
    if not _can_manage_admin_at(admin_id, target_user_id, current_pos, target_pos):
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": "Insufficient role position to moderate this admin",
                }
            },
        )
    # Re-assert the same decision as the write executes. Folding the CAS into
    # the gate itself keeps callers (and test doubles) on a single hook and
    # makes a promotion landing between the read and the ban/unban a 409.
    _assert_admin_target_hierarchy_at_write(db, admin_id, target_user_id)
    return True


# Write-time re-assertion of the decision ``_ensure_can_target_admin`` samples
# up front. That gate reads both positions in a separate, autocommitted query;
# a target promoted (or an actor demoted) in that window would still be banned
# or unbanned by an actor who no longer outranks it. The predicate below is
# evaluated by the database *as the CAS write executes*, so a stale grant
# matches zero rows. Non-admin targets stay unrestricted, mirroring the gate's
# early return; fixed SQL text with every external value bound as a parameter.
_POSITION_SQL = (
    "(SELECT COALESCE(MAX(r.position), 0) "
    "FROM admin_roles r "
    "JOIN admin_role_assignments a ON r.id = a.role_id "
    "WHERE a.admin_id = ?)"
)


def _assert_admin_target_hierarchy_at_write(db, actor_id: int, target_id: int) -> None:
    """Fail closed with 409 if the target's rank rose after the read gate.

    A no-op ``UPDATE`` is used as the compare-and-swap because every driver
    reports matched-row counts for ``UPDATE`` (unlike ``SELECT``). ``auth_users``
    is used rather than ``admin_users`` so ordinary (non-admin) targets -- which
    the pre-check deliberately leaves ungated -- still match the row.
    """
    cursor = db.execute(
        "UPDATE auth_users SET id = id WHERE id = ? "
        "AND (NOT EXISTS (SELECT 1 FROM admin_users au WHERE au.id = ?) "
        f"OR {_POSITION_SQL} > {_POSITION_SQL})",
        (target_id, target_id, actor_id, target_id),
    )
    rowcount = getattr(cursor, "rowcount", None)
    if isinstance(rowcount, int) and rowcount <= 0:
        raise HTTPException(
            status_code=409,
            detail={
                "error": {
                    "code": 409,
                    "message": "Admin hierarchy changed concurrently, retry",
                }
            },
        )


def _get_reports_module():
    reports = api.get_reports()
    if not reports:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Reports module unavailable"}},
        )
    return reports


def _message_report_to_response(report) -> MessageReportResponse:
    data = {
        "id": str(report.id),
        "message_id": str(report.message_id),
        "channel_id": str(report.channel_id),
        "server_id": str(report.server_id) if report.server_id is not None else None,
        "reporter_id": str(report.reporter_id),
        "reported_user_id": str(report.reported_user_id),
        "reason": redact_secrets(report.reason),
        # SEC-217: the sibling enhanced-report reads normalise and redact
        # this same stored ``reports`` column on the way out. Keep every
        # report read branch on the same guard so a legacy row cannot leak
        # a credential or a bidi/control character to a reviewer.
        "category": _safe_label(redact_secrets(report.category)),
        "details": redact_secrets(report.details),
        "message_content": redact_secrets(report.message_content),
        "status": report.status.value
        if hasattr(report.status, "value")
        else str(report.status),
        "reported_at": report.reported_at,
        "reviewed_at": report.reviewed_at,
        "reviewed_by": str(report.reviewed_by)
        if report.reviewed_by is not None
        else None,
        "admin_notes": redact_secrets(report.admin_notes),
        "action_taken": redact_secrets(report.action_taken),
    }
    for field in _MESSAGE_REPORT_TEXT_FIELDS:
        data[field] = redact_secrets(data[field])
    return MessageReportResponse(**data)


def _user_report_to_response(report) -> UserReportResponse:
    data = {
        "id": str(report.id),
        "reported_user_id": str(report.reported_user_id),
        "reporter_id": str(report.reporter_id),
        "reason": redact_secrets(report.reason),
        # SEC-217: the sibling enhanced-report reads normalise and redact
        # this same stored ``reports`` column on the way out. Keep every
        # report read branch on the same guard so a legacy row cannot leak
        # a credential or a bidi/control character to a reviewer.
        "category": _safe_label(redact_secrets(report.category)),
        "details": redact_secrets(report.details),
        "evidence_message_ids": [str(i) for i in (report.evidence_message_ids or [])],
        "status": report.status.value
        if hasattr(report.status, "value")
        else str(report.status),
        "reported_at": report.reported_at,
        "reviewed_at": report.reviewed_at,
        "reviewed_by": str(report.reviewed_by)
        if report.reviewed_by is not None
        else None,
        "admin_notes": redact_secrets(report.admin_notes),
        "action_taken": redact_secrets(report.action_taken),
    }
    # Same read-time guard as the message-report serializer: these legacy rows
    # predate write-time scrubbing, so a credential pasted into any free-text
    # column must not reach an authorized reviewer through this list endpoint.
    for field in _MESSAGE_REPORT_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return UserReportResponse(**data)


def _hash_report_to_response(report) -> HashReportResponse:
    """Serialize a hash report, redacting legacy free text on read."""
    data = {
        "id": str(report.id),
        "hash_value": report.hash_value,
        "phash_value": report.phash_value,
        "reporter_id": str(report.reporter_id),
        "reporter_username": report.reporter_username,
        # Read-time redaction of legacy free text, mirroring the inline
        # hash-report response path: reason/details/admin_notes are
        # admin-supplied and can carry a credential from before write-time
        # scrubbing landed.
        "reason": redact_secrets(report.reason),
        "details": redact_secrets(report.details),
        "status": report.status,
        "reported_at": report.reported_at,
        "reviewed_at": report.reviewed_at,
        "reviewed_by": str(report.reviewed_by) if report.reviewed_by else None,
        "admin_notes": redact_secrets(report.admin_notes),
        "uploader_id": str(report.uploader_id) if report.uploader_id else None,
        "message_id": str(report.message_id) if report.message_id else None,
        "attachment_url": report.attachment_url,
        "block_uploader": report.block_uploader,
    }
    # Same read-time guard as the other report serializers: a legacy row can
    # still carry a credential pasted into a free-text column, so scrub those
    # fields before the response is built.
    for field in _MESSAGE_REPORT_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return HashReportResponse(**data)


@router.get(
    "/hash-reports",
    response_model=List[HashReportResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_hash_reports(
    request: Request,
    status_filter: Optional[str] = Query(None, max_length=32),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1000000),
):
    """
    Retrieve a list of content hash reports for review.

    Allows filtering by status and supports pagination.
    """
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")
    from src.core import admin

    try:
        reports = admin.get_hash_reports(status_filter, limit, offset)
        return [_hash_report_to_response(r) for r in reports]
    except Exception as e:
        logger.error(f"Hash reports error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/hash-reports/counts",
    response_model=HashReportCountsResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_hash_report_counts(request: Request):
    """
    Get the total number of content hash reports, grouped by status.
    """
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")
    from src.core import admin

    # The GROUP BY count scans the whole (unbounded, unretained)
    # media_hash_reports table, and the moderator queue reloads it alongside
    # every list page. Serve it through the same short-TTL, single-flight
    # summary cache as the enhanced-reports counts sibling: the host/scope
    # gates above run on every request before the cache is consulted, and
    # the cached payload is a system-wide summary with no per-admin data.
    return HashReportCountsResponse(
        **get_or_compute(
            "hash_report_counts",
            (),
            admin.get_hash_report_counts,
            _REPORTS_TTL_SECONDS,
        )
    )


@router.post(
    "/hash-reports/{report_id}/review",
    response_model=HashReportReviewResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Report not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def review_hash_report(
    report_id: SnowflakeIDParam,
    review: HashReportReviewRequest,
    request: Request,
):
    """
    Submit a review for a specific content hash report.

    Updates the report status and optionally takes action against the reported content.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "reports.action")
    from src.core import admin

    if not admin.review_hash_report(report_id, admin_id, review.action, review.notes):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Report not found"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "moderation.report.review",
        "hash_report",
        int(report_id),
        {"action": review.action, "notes": review.notes},
    )
    return HashReportReviewResponse(success=True, action=review.action)


@router.get(
    "/message-reports",
    response_model=List[MessageReportResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_message_reports(
    request: Request,
    status_filter: Optional[str] = Query(None, max_length=32),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1000000),
    before: Optional[str] = Query(
        None,
        max_length=41,
        description="Keyset cursor: 'reported_at:id' of the last row seen",
    ),
):
    """Retrieve message reports for admin review."""
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")
    reports = _get_reports_module()

    try:
        # The legacy call shape is kept when no cursor is supplied, so
        # existing callers and test doubles see the exact same arguments.
        cursor = {"before": before} if isinstance(before, str) else {}
        return [
            _message_report_to_response(r)
            for r in reports.get_message_reports(status_filter, limit, offset, **cursor)
        ]
    except HardeningViolation as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        ) from exc
    except Exception as e:
        logger.error(f"Message reports error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/message-reports/counts",
    response_model=ModerationReportCountsResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_message_report_counts(request: Request):
    """Get message report counts grouped by status."""
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")

    # See get_hash_report_counts: collapse the whole-table GROUP BY count
    # that every moderator-queue list load re-issues into one short-TTL,
    # single-flight computation. The scope gate above still runs per request.
    def _load() -> dict:
        return _get_reports_module().get_message_report_counts()

    return ModerationReportCountsResponse(
        **get_or_compute("message_report_counts", (), _load, _REPORTS_TTL_SECONDS)
    )


@router.get(
    "/reports",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_enhanced_reports(
    request: Request,
    status_filter: Optional[str] = Query(None, max_length=32),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    """List enhanced (``reports`` table) reports for moderator review.

    The enhanced submission pipeline persists to the ``reports`` table, which
    is separate from ``message_reports``/``user_reports``. Exposing it here
    keeps those reports visible in the moderator queue instead of orphaned.
    """
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")

    def _load() -> dict:
        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database unavailable"}},
            )
        clauses = []
        params: List[Any] = []
        if status_filter:
            clauses.append("status = ?")
            params.append(status_filter)
        where = (" AND ".join(clauses)) if clauses else "1=1"
        # The total comes from an uncorrelated scalar subquery, not a
        # ``COUNT(*) OVER()`` window. Both return the same number in one round
        # trip, but a window function must materialise (and sort) EVERY matching
        # row before LIMIT/OFFSET applies -- with ``SELECT *`` that means
        # dragging the whole filtered table, large text columns included,
        # through memory for a single page. SQLite evaluates the scalar
        # aggregate once against the index and then does a bounded, ordered
        # seek for the page itself (the same fix as the artifacts listing).
        # The count subquery repeats the same predicates, so its placeholders
        # are bound first: count params, page params, then LIMIT/OFFSET.
        rows = db.fetch_all(
            f"SELECT *, (SELECT COUNT(*) FROM reports WHERE {where}) AS _report_total "
            f"FROM reports WHERE {where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
            tuple(params + params + [limit, offset]),
        )
        if rows and isinstance(rows[0], dict):
            total = int(rows[0]["_report_total"] or 0)
            # Never mutate the row dicts: fetch_all caches them, so popping the
            # helper column would corrupt every later identical request.
            items = [
                {k: v for k, v in row.items() if k != "_report_total"} for row in rows
            ]
        elif rows:
            total = int(rows[0][-1] or 0)
            items = [dict(row) for row in rows]
        elif offset:
            # A page beyond the end has no row to carry the window total; one
            # cheap COUNT keeps ``total`` accurate for that rare case.
            total_row = db.fetch_one(
                f"SELECT COUNT(*) AS count FROM reports WHERE {where}", tuple(params)
            )
            total = int(total_row["count"]) if total_row else 0
            items = []
        else:
            total = 0
            items = []
        # Status/category are rendered as filter chips and chart labels in the
        # moderator UI.  Normalize control characters out of those two fields;
        # the free-text body is scrubbed separately below.
        for item in items:
            _scrub_report_item(item)
            if "status" in item:
                item["status"] = _safe_label(item["status"])
            if "category" in item:
                item["category"] = _safe_label(item["category"])
        # Resolve the user ids referenced by this authorized page in bounded
        # IN chunks instead of one lookup per report (N+1). The scope gate has
        # already run; only ids from this page are queried, so no other
        # caller's data can be pulled in.
        _enrich_report_users(db, items)
        return {
            "items": items,
            "total": total,
            "has_more": offset + len(items) < total,
        }

    return get_or_compute(
        "reports_page",
        (status_filter, limit, offset),
        _load,
        _REPORTS_TTL_SECONDS,
    )


@router.get(
    "/reports/counts",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_enhanced_report_counts(request: Request):
    """Counts of enhanced reports grouped by status."""
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")

    def _load() -> dict:
        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database unavailable"}},
            )
        counts: Dict[str, int] = {}
        # Bound the number of status buckets so a corrupt/crafted status value
        # cannot turn this aggregate into an unbounded response.
        rows = db.fetch_all(
            "SELECT status, COUNT(*) as count FROM reports GROUP BY status LIMIT 200"
        )
        total = 0
        for row in rows:
            status = _safe_label(row["status"])
            count = int(row["count"])
            counts[status] = count
            total += count
        counts["total"] = total
        return counts

    return get_or_compute("reports_counts", (), _load, _REPORTS_TTL_SECONDS)


@router.post(
    "/message-reports/{report_id}/review",
    response_model=ModerationReportReviewResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Report not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def review_message_report(
    report_id: SnowflakeIDParam,
    review: ModerationReportReviewRequest,
    request: Request,
):
    """Review a specific message report."""
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "reports.action")
    reports = _get_reports_module()

    if not reports.review_message_report(
        report_id, admin_id, review.action, review.notes
    ):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Report not found"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "moderation.report.review",
        "message_report",
        int(report_id),
        {"action": review.action, "notes": review.notes},
    )
    return ModerationReportReviewResponse(success=True, action=review.action)


@router.get(
    "/user-reports",
    response_model=List[UserReportResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_user_reports(
    request: Request,
    status_filter: Optional[str] = Query(None, max_length=32),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1000000),
    before: Optional[str] = Query(
        None,
        max_length=41,
        description="Keyset cursor: 'reported_at:id' of the last row seen",
    ),
):
    """Retrieve user behavior reports for admin review."""
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")
    reports = _get_reports_module()

    try:
        # See get_message_reports: keep the legacy call shape without a cursor.
        cursor = {"before": before} if isinstance(before, str) else {}
        return [
            _user_report_to_response(r)
            for r in reports.get_user_reports(status_filter, limit, offset, **cursor)
        ]
    except HardeningViolation as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        ) from exc
    except Exception as e:
        logger.error(f"User reports error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/user-reports/counts",
    response_model=ModerationReportCountsResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_user_report_counts(request: Request):
    """Get user report counts grouped by status."""
    check_host_restriction(request)
    require_admin_permission(request, "reports.read")

    # See get_hash_report_counts: collapse the whole-table GROUP BY count
    # that every moderator-queue list load re-issues into one short-TTL,
    # single-flight computation. The scope gate above still runs per request.
    def _load() -> dict:
        return _get_reports_module().get_user_report_counts()

    return ModerationReportCountsResponse(
        **get_or_compute("user_report_counts", (), _load, _REPORTS_TTL_SECONDS)
    )


@router.post(
    "/user-reports/{report_id}/review",
    response_model=ModerationReportReviewResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Report not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def review_user_report(
    report_id: SnowflakeIDParam,
    review: ModerationReportReviewRequest,
    request: Request,
):
    """Review a specific user report."""
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "reports.action")
    reports = _get_reports_module()

    if not reports.review_user_report(report_id, admin_id, review.action, review.notes):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Report not found"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "moderation.report.review",
        "user_report",
        int(report_id),
        {"action": review.action, "notes": review.notes},
    )
    return ModerationReportReviewResponse(success=True, action=review.action)


@router.get(
    "/blocked-hashes",
    response_model=List[BlockedHashResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_blocked_hashes(
    request: Request,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1000000),
):
    """
    List all currently blocked content hashes.
    """
    check_host_restriction(request)
    require_admin_permission(request, "blocked_hashes.read")
    from src.core import admin

    return [
        BlockedHashResponse(
            hash_value=h.hash_value,
            # Moderation reasons are admin-supplied free text stored verbatim
            # in media_blocked_hashes. Write-time scrubbing cannot clean rows
            # written before it landed, so scrub on read to keep a historical
            # credential from reaching an authorized reviewer.
            reason=redact_secrets(h.reason),
            blocked_at=h.blocked_at,
            blocked_by=h.blocked_by,
            auto_blocked=h.auto_blocked,
            hash_type=h.hash_type,
            phash_threshold=h.phash_threshold,
        )
        for h in admin.get_blocked_hashes(limit, offset)
    ]


@router.post(
    "/blocked-hashes",
    response_model=BlockHashResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def block_hash_manually(block_request: ManualBlockHashRequest, request: Request):
    """
    Manually add a content hash to the blocklist.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.hashes")
    from src.core import admin

    hash_value = block_request.hash_value.strip().lower()
    hash_type = "phash" if len(hash_value) <= 32 else "sha256"
    valid_lengths = (16, 32) if hash_type == "phash" else (64,)
    if len(hash_value) not in valid_lengths or any(
        c not in "0123456789abcdef" for c in hash_value
    ):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": f"Invalid {hash_type} hash"}},
        )
    phash_threshold = 10 if hash_type == "phash" else 0
    if not admin.block_hash(
        hash_value,
        block_request.reason,
        admin_id,
        hash_type,
        phash_threshold,
    ):
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Failed to block hash"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "moderation.hash.block",
        "content_hash",
        None,
        {
            "hash_value": hash_value,
            "hash_type": hash_type,
            "reason": block_request.reason,
        },
    )
    return BlockHashResponse(success=True, hash_value=hash_value, hash_type=hash_type)


@router.delete(
    "/blocked-hashes/{hash_value}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def unblock_hash(hash_value: str, request: Request):
    """
    Remove a content hash from the blocklist.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.hashes")
    from src.core import admin

    if not admin.unblock_hash(hash_value):
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Failed to unblock hash"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "moderation.hash.unblock",
        "content_hash",
        None,
        {"hash_value": hash_value},
    )
    return SuccessResponse(success=True, message=None)


@router.get(
    "/blocked-users",
    response_model=List[BlockedUserResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_blocked_users(
    request: Request,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1000000),
):
    """
    Retrieve a list of all currently blocked or banned users.
    """
    check_host_restriction(request)
    require_admin_permission(request, "blocked_users.read")
    from src.core import admin

    return [
        BlockedUserResponse(
            user_id=str(u.user_id),
            # Username and block reason are free text stored verbatim in
            # media_blocked_users (joined from auth_users for the username).
            # A credential pasted into either reached any admin with the
            # matching read grant, including rows written before write-time
            # scrubbing landed. Scrub both on read.
            username=redact_secrets(u.username),
            reason=redact_secrets(u.reason),
            blocked_at=u.blocked_at,
            blocked_by=str(u.blocked_by) if u.blocked_by is not None else None,
            expires_at=u.expires_at,
        )
        for u in admin.get_blocked_users(limit, offset)
    ]


@router.post(
    "/blocked-users",
    response_model=BlockUserResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def block_user(block_request: BlockUserRequest, request: Request):
    """
    Block or ban a specific user from the platform.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.bans")
    from src.core import admin

    # A platform-wide ban is a privilege mutation. Bind the caller-supplied
    # user id through the strict ASCII snowflake gate before any hierarchy
    # check or write: the SnowflakeID schema rejects bool/coercible tokens on
    # the normal HTTP path, but a directly constructed body or internal caller
    # bypasses that validation. Bare ``int()`` laundered those tokens
    # (``True``->1, ``5.9``->5, ``"١٢٣"``->123, ``"1_2"``->12) into a DIFFERENT
    # target before the ban INSERT. parse_id fails closed with 400 so the
    # laundered id can never reach the hierarchy gate or admin.block_user.
    try:
        target_id = parse_id(block_request.user_id, "user_id")
    except (HardeningViolation, TypeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request data"}},
        )
    is_admin_target = _ensure_can_target_admin(admin_id, target_id)
    if is_admin_target:
        # SECURITY: the gate above samples the target's role position once.
        # A promotion of the target (or demotion of the actor) in the
        # gate->write window left the ban/unban write using a stale,
        # previously-authorized snapshot. Re-assert the hierarchy as the
        # write executes: a no-op UPDATE whose WHERE recomputes both max
        # positions matches zero rows when the actor no longer outranks the
        # target, and _assert_hierarchy_at_write refuses with 409 before any
        # ban/unban side effect. Non-admin targets are unaffected.
        from .users.admin_users import _assert_hierarchy_at_write

        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database not available"}},
            )
        _assert_hierarchy_at_write(db, admin_id, target_id)
    if not admin.block_user(
        target_id,
        block_request.reason,
        admin_id,
        block_request.duration_hours,
    ):
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Failed to block user"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "user.ban",
        "user",
        target_id,
        {
            "reason": block_request.reason,
            "duration_hours": block_request.duration_hours,
        },
    )
    return BlockUserResponse(success=True, user_id=block_request.user_id)


@router.delete(
    "/blocked-users/{user_id}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def unblock_user(user_id: SnowflakeIDParam, request: Request):
    """
    Lift a block or ban from a specific user.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.bans")
    from src.core import admin

    # Same strict ASCII snowflake gate as block_user: a directly constructed
    # call (or internal caller) bypassing FastAPI's SnowflakeIDParam validation
    # must not launder a coercible token into a different target id.
    try:
        target_id = parse_id(user_id, "user_id")
    except (HardeningViolation, TypeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request data"}},
        )
    is_admin_target = _ensure_can_target_admin(admin_id, target_id)
    if is_admin_target:
        # SECURITY: the gate above samples the target's role position once.
        # A promotion of the target (or demotion of the actor) in the
        # gate->write window left the ban/unban write using a stale,
        # previously-authorized snapshot. Re-assert the hierarchy as the
        # write executes: a no-op UPDATE whose WHERE recomputes both max
        # positions matches zero rows when the actor no longer outranks the
        # target, and _assert_hierarchy_at_write refuses with 409 before any
        # ban/unban side effect. Non-admin targets are unaffected.
        from .users.admin_users import _assert_hierarchy_at_write

        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database not available"}},
            )
        _assert_hierarchy_at_write(db, admin_id, target_id)
    if not admin.unblock_user(target_id):
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Failed to unblock user"}},
        )
    log_admin_mutation(request, admin_id, "user.unban", "user", target_id, None)
    return SuccessResponse(success=True, message=None)


def _rule_to_response(rule) -> AutomodRuleResponse:
    return AutomodRuleResponse(
        id=str(rule.id),
        server_id=str(rule.server_id),
        name=redact_secrets(rule.name),
        rule_type=rule.rule_type.value
        if hasattr(rule.rule_type, "value")
        else str(rule.rule_type),
        enabled=bool(rule.enabled),
        # Free-text fields below are admin-supplied and stored verbatim in
        # the rule table. Write-time scrubbing cannot clean rows written
        # before it landed, so scrub on read to keep a historical
        # credential from reaching any admin holding automod.read.
        config=redact_secrets(rule.config),
        actions=[
            AutomodRuleAction(
                action_type=cast(
                    ActionTypeValue,
                    a.action_type.value
                    if hasattr(a.action_type, "value")
                    else str(a.action_type),
                ),
                duration_seconds=a.duration_seconds,
                reason=redact_secrets(a.reason),
                notify_user=a.notify_user,
                metadata=redact_secrets(a.metadata or {}),
            )
            for a in (rule.actions or [])
        ],
        exempt_roles=[str(r) for r in (rule.exempt_roles or [])],
        exempt_channels=[str(c) for c in (rule.exempt_channels or [])],
        priority=rule.priority,
        check_all=bool(rule.check_all),
        created_at=rule.created_at,
        updated_at=rule.updated_at,
        created_by=str(rule.created_by),
    )


@router.get(
    "/automod/rules",
    response_model=List[AutomodRuleResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_automod_rules(request: Request, server_id: SnowflakeIDParam):
    """
    Retrieve the list of AutoMod rules configured for a specific server.
    """
    check_host_restriction(request)
    require_admin_permission(request, "automod.read")
    from src.core import automod

    try:
        rules = automod.get_server_rules(int(server_id))
        return [_rule_to_response(r) for r in rules]
    except Exception as e:
        logger.error(f"Automod rules error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/automod/rules",
    response_model=AutomodRuleResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_automod_rule(body: AutomodRuleCreateRequest, request: Request):
    """
    Create a new AutoMod rule for a server.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.rules")
    from src.core import automod
    from src.core.automod.models import RuleType

    # Platform-admin rule creation writes a server-scoped rule. Bind the
    # caller-supplied server id through the strict ASCII snowflake gate before
    # any write: the SnowflakeID schema rejects bool/coercible tokens on the
    # normal HTTP path, but a directly constructed body or internal caller
    # bypasses that validation. Bare ``int()`` laundered those tokens
    # (``True``->1, ``5.9``->5, ``"١٢٣"``->123, ``"1_2"``->12) into a rule bound
    # to a DIFFERENT server. parse_id fails closed with 400 before any write.
    # The same strict gate must cover EVERY id in the two exempt-id batches.
    # A bare ``int()`` comprehension let a malformed-but-coercible entry sit
    # next to valid ids and silently persist a DIFFERENT exempt role/channel
    # (``True``->1, ``5.9``->5, ``"1_2"``->12, ``"٤٢"``->42). Exempt ids are
    # consulted on every message check, so one laundered entry widened the
    # exemption for a role/channel the rule author never named. Parse each id
    # with parse_id and fail the whole request closed before any rule write.
    try:
        server_id = parse_id(body.server_id, "server_id")
        exempt_roles = (
            [parse_id(r, "exempt role ID") for r in body.exempt_roles]
            if body.exempt_roles
            else None
        )
        exempt_channels = (
            [parse_id(c, "exempt channel ID") for c in body.exempt_channels]
            if body.exempt_channels
            else None
        )
    except (HardeningViolation, TypeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request data"}},
        )

    try:
        rule_type = RuleType(body.rule_type)
    except Exception:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid rule type"}},
        )
    try:
        rule = automod.create_rule(
            user_id=int(admin_id),
            server_id=server_id,
            name=body.name,
            rule_type=rule_type,
            rule_config=body.config,
            actions=[a.model_dump() for a in body.actions],
            exempt_roles=exempt_roles,
            exempt_channels=exempt_channels,
            priority=body.priority or 0,
            check_all=bool(body.check_all),
            # Platform admins are authorized via admin.moderation.rules above,
            # not server.automod membership; skip the manager-layer guard.
            _skip_authz=True,
        )
        if body.enabled is False:
            automod.set_rule_enabled(int(admin_id), rule.id, False, _skip_authz=True)
            refreshed = automod.get_rule(rule.id)
            if refreshed is not None:
                rule = refreshed
        log_admin_mutation(
            request,
            admin_id,
            "moderation.rule.create",
            "automod_rule",
            int(rule.id),
            {"name": body.name, "server_id": server_id, "rule_type": body.rule_type},
        )
        return _rule_to_response(rule)
    except Exception as e:
        logger.error(f"Create automod rule error: {e}", exc_info=True)
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Failed to create rule"}},
        )


@router.patch(
    "/automod/rules/{rule_id}",
    response_model=AutomodRuleResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Rule not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def update_automod_rule(
    rule_id: SnowflakeIDParam,
    body: AutomodRuleUpdateRequest,
    request: Request,
):
    """
    Update an existing AutoMod rule.
    """
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.moderation.rules")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_automod_rule_denial(
                request, "moderation.rule.update", "automod_rule_update_denied"
            )
        raise
    from src.core import automod

    try:
        update_kwargs: Dict[str, Any] = {}
        if body.name is not None:
            update_kwargs["name"] = body.name
        if body.config is not None:
            update_kwargs["rule_config"] = body.config
        if body.actions is not None:
            update_kwargs["actions"] = [a.model_dump() for a in body.actions]
        if body.exempt_roles is not None:
            update_kwargs["exempt_roles"] = body.exempt_roles
        if body.exempt_channels is not None:
            update_kwargs["exempt_channels"] = body.exempt_channels
        if body.priority is not None:
            update_kwargs["priority"] = body.priority
        if body.check_all is not None:
            update_kwargs["check_all"] = body.check_all
        if update_kwargs:
            automod.update_rule(
                user_id=int(admin_id),
                rule_id=rule_id,
                # Authorized via admin.moderation.rules above.
                _skip_authz=True,
                **update_kwargs,
            )
        if body.enabled is not None:
            automod.set_rule_enabled(
                int(admin_id), rule_id, body.enabled, _skip_authz=True
            )
        rule = automod.get_rule(rule_id)
        if not rule:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Rule not found"}},
            )
        log_admin_mutation(
            request,
            admin_id,
            "moderation.rule.update",
            "automod_rule",
            int(rule_id),
            {"changed_fields": sorted(update_kwargs), "enabled": body.enabled},
        )
        return _rule_to_response(rule)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Update automod rule error: {e}", exc_info=True)
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Failed to update rule"}},
        )


@router.delete(
    "/automod/rules/{rule_id}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        404: {"model": ErrorResponse, "description": "Rule not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def delete_automod_rule(rule_id: SnowflakeIDParam, request: Request):
    """
    Permanently delete an AutoMod rule.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.rules")
    from src.core import automod

    try:
        if not automod.delete_rule(
            user_id=int(admin_id), rule_id=rule_id, _skip_authz=True
        ):
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Rule not found"}},
            )
        log_admin_mutation(
            request,
            admin_id,
            "moderation.rule.delete",
            "automod_rule",
            int(rule_id),
            None,
        )
        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete automod rule error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


# The global AutoMod config's ``ai`` section carries live backend credentials
# (``api_key`` for the custom/openai/perspective adapters).  The config *read*
# route is gated by ``automod.read``, which any moderator-level role can hold;
# emitting those values verbatim let such a role lift the configured API key
# without ever holding the scope that set it.  Mask credential fields unless
# the caller also holds ``admin.moderation.config`` -- the scope that may write
# (and therefore already knows) the secret.
_AUTOMOD_SECRET_MASK = "********"
_AUTOMOD_SECRET_FIELDS = frozenset(
    {
        "apikey",
        "clientsecret",
        "secret",
        "secretkey",
        "token",
        "accesstoken",
        "password",
        "credential",
        "credentials",
        "privatekey",
    }
)


def _is_automod_secret_field(key: Any) -> bool:
    normalized = "".join(ch for ch in str(key).lower() if ch.isalnum())
    return normalized in _AUTOMOD_SECRET_FIELDS


def _mask_automod_ai_secrets(value: Any) -> Any:
    """Return a copy of an AI config with credential values masked."""
    if isinstance(value, dict):
        return {
            key: (
                _AUTOMOD_SECRET_MASK
                if _is_automod_secret_field(key)
                else _mask_automod_ai_secrets(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_mask_automod_ai_secrets(item) for item in value]
    return value


def _may_read_automod_secrets(admin_id: int) -> bool:
    """True only with the scope that owns the AI credentials."""
    from src.core.admin.permissions import check_admin_permission

    db = api.get_db()
    if db is None:
        return False
    return bool(check_admin_permission(admin_id, "admin.moderation.config", db))


@router.get(
    "/automod/config",
    response_model=AutomodConfigResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
    },
)
async def get_automod_config(request: Request):
    """
    Retrieve the global configuration settings for the AutoMod system.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "automod.read")
    automod_config = config.get("automod", {}) or {}
    ai = automod_config.get("ai", {}) or {}
    return AutomodConfigResponse(
        enabled=automod_config.get("enabled", True),
        # ``automod.read`` alone must not expose live AI backend credentials.
        # Only a holder of the scope that may write this config (and therefore
        # already knows the key) receives the unmasked values.
        ai=ai if _may_read_automod_secrets(admin_id) else _mask_automod_ai_secrets(ai),
    )


@router.put(
    "/automod/config",
    response_model=AutomodConfigResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Insufficient permissions"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def update_automod_config(body: AutomodConfigUpdateRequest, request: Request):
    """
    Update the global AutoMod configuration settings.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.moderation.config")
    current = config.get("automod", {}) or {}
    if body.enabled is not None:
        current["enabled"] = body.enabled
    if body.ai is not None:
        merged = {**(current.get("ai", {}) or {}), **body.ai}
        current["ai"] = merged
    config.set("automod", current)
    # This write changes security-relevant enforcement state (whether
    # automated moderation runs and which AI backend receives moderated
    # content).  It used to discard the token-authenticated admin id and
    # leave no row in the dual file/DB audit log, so neither the actor nor
    # the changed fields were recoverable.  ``config.update`` is one of the
    # privileged action identifiers that forces the DB audit sink even
    # when an operator disabled DB logging.  Only server-derived, bounded
    # values are recorded: caller-supplied URLs and API keys are never
    # copied into the permanent trail.
    log_admin_mutation(
        request,
        admin_id,
        "config.update",
        "config",
        None,
        {
            "config_key": "automod",
            "enabled": body.enabled,
            "ai_keys_changed": sorted(body.ai) if body.ai else [],
        },
    )
    try:
        from src.core import automod
        from fastapi.concurrency import run_in_threadpool

        await run_in_threadpool(automod.reload_config)
    except Exception:
        logger.warning("Failed to reload automod config after update", exc_info=True)
    return AutomodConfigResponse(
        enabled=current.get("enabled", True),
        ai=current.get("ai", {}),
    )
