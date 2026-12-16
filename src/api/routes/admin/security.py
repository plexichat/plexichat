"""
Admin security routes.
"""

from fastapi import APIRouter, Request, HTTPException, Query
from typing import Any, Dict, List, cast
import secrets

from src.api.schemas.admin import (
    BlockedIPResponse,
    IPBlockRequest,
    BannedUsernameResponse,
    BannedUsernameCreate,
    ForceLogoutRequest,
    LogoutAllRequest,
    UserLockRequest,
    AccessTokenCreateRequest,
    AccessTokenCreateResponse,
    AccessTokenResponse,
    AccessTokenUpdateRequest,
    AccessTokenRotateRequest,
    AccessTokenRevokeRequest,
    AccessTokenUnrevokeRequest,
    AccessTokenScopeCreateRequest,
    AccessTokenScopeRemoveRequest,
    AccessTokenScopeResponse,
    AccessTokenDetailResponse,
    AccessTokenUsageEventResponse,
    AccessTokenUsageIPResponse,
    AccessTokenUsagePathResponse,
)
from src.api.schemas.common import ErrorResponse, SnowflakeIDParam, SuccessResponse
from src.core.security.hardening import parse_id
from src.core.security.expiry_bounds import validate_token_expiry
from src.core.telemetry.scrubbing import redact_secrets
from .utils import (
    check_host_restriction,
    require_admin_permission,
)
from ._audit import log_admin_mutation
import utils.logger as logger

router = APIRouter()

# Free-text columns served by the admin access-token detail read. Token names
# and descriptions are admin-supplied; usage-event user agents and paths are
# client-controlled. Write-time scrubbing only protects rows written after it
# landed, so these are scrubbed on read too: a historical row can still carry
# a pasted credential that would otherwise reach an authorized reviewer.
_ACCESS_TOKEN_TEXT_FIELDS = (
    "name",
    "description",
    "last_used_user_agent",
    "last_used_path",
)
_ACCESS_TOKEN_SCOPE_TEXT_FIELDS = ("value",)
_ACCESS_TOKEN_EVENT_TEXT_FIELDS = ("path", "user_agent")

# ``reason`` on a blocked-IP row is admin-supplied free text. The core
# blacklist stores and decrypts it verbatim (it is deliberately kept out of
# the application log because a pasted credential can ride along in a ban
# reason), so a historical row still reaches an authorized reviewer intact.
# Redact it on read, matching the access-token and report read paths.
_BLOCKED_IP_TEXT_FIELDS = ("reason",)

# ``reason`` on a banned-username row is admin-supplied free text. The core
# blacklist stores it verbatim (a pasted credential can ride along in a ban
# reason), so a historical row still reaches an authorized reviewer intact.
# Redact it on read, matching the blocked-IP, access-token and report reads.
_BANNED_USERNAME_TEXT_FIELDS = ("reason",)

# These three lists sit on attacker-growable tables: any holder of the matching
# security scope can create rows without a server-side cap. Serving the whole
# table in one request let a single admin turn a bloated table into an
# unbounded allocation (and, for blocked IPs, an unbounded per-row decrypt
# pass) that stalls a worker. Bound both the page size and how far it may
# paginate -- the same contract the other admin listing routes already use.
_MAX_SECURITY_LIST_LIMIT = 500
_MAX_SECURITY_LIST_OFFSET = 1_000_000

# Minting a replacement API access token hands a fresh bearer secret to the
# caller. A valid session + scope alone is not enough for that: anyone holding
# a stolen admin session could rotate a token and exfiltrate the new secret.
# Reuse the admin-auth password primitives (Argon2 verify + the account-scoped,
# fail-closed attempt budget) for a step-up check. Missing, wrong, and
# error-path confirmations all collapse to one public error; the submitted
# secret and the underlying exception text are never logged or returned.
_ADMIN_REAUTH_REQUIRED_ERROR = "Step-up authentication required"
_ADMIN_REAUTH_THROTTLE_ERROR = "Too many confirmation attempts; try again later"


def _require_admin_reauth(admin_id: int, confirm_password: str | None) -> None:
    """Fail closed unless ``confirm_password`` re-authenticates this admin.

    Raises a uniform 401 for a missing/wrong confirmation or a store error, and
    429 when the account-scoped password budget is exhausted. Guessing is
    bounded per admin (not per session) by reusing ``_check_admin_password_budget``;
    the credential itself is checked by ``_verify_admin_password``.
    """
    from src.api import get_db
    from src.core.admin.auth.helpers import (
        _check_admin_password_budget,
        _verify_admin_password,
    )

    def _deny() -> HTTPException:
        return HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": _ADMIN_REAUTH_REQUIRED_ERROR}},
        )

    if not isinstance(confirm_password, str) or not confirm_password:
        raise _deny()
    try:
        db = get_db()
        if db is None:
            raise _deny()
        if not _check_admin_password_budget(int(admin_id)):
            raise HTTPException(
                status_code=429,
                detail={
                    "error": {"code": 429, "message": _ADMIN_REAUTH_THROTTLE_ERROR}
                },
            )
        valid, _row, _message = _verify_admin_password(
            db, int(admin_id), confirm_password
        )
    except HTTPException:
        raise
    except Exception:
        # Never surface or log the secret (or an exception that may echo it).
        raise _deny()
    if not valid:
        raise _deny()

    # A successful confirmation proves possession of the credential, exactly
    # like a successful login, so it must refund the slot it just spent.
    # Wrong guesses remain counted, so the guessing budget is unchanged; but
    # an operator who performs several distinct confirmations in one session
    # (rotate a token, change 2FA, revoke sessions) is not throttled out of
    # the fifth one. Best effort: the confirmed mutation must not fail
    # because the counter store is briefly unavailable.
    try:
        from src.core.database import reset_rate_limit

        reset_rate_limit(f"admin_login_account:{int(admin_id)}")
    except Exception:
        pass


def _audit_access_token_scope_denial(
    request: Request, action: str, reason: str
) -> None:
    """Record a refused API-token scope mutation in the forced DB audit sink.

    A caller without ``admin.security.tokens`` used to receive a uniform
    401/403 with no operator-trail row, while every successful scope change
    writes a forced ``security.token.scope.*`` row. Emit one failed row with a
    single fixed reason: never the submitted scope value, token id or raw
    client IP, and a failed audit write must never turn the refusal into a 500.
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
            # Ungated/unauthenticated denials still get an audit row; 0 marks
            # "no resolvable admin" without dropping the record.
            admin_id or 0,
            action,
            "access_token",
            None,
            {"reason": reason},
            status="failed",
        )
    except Exception:
        logger.warning("Failed to record API-token scope denial audit", exc_info=True)


def _audit_ip_denial(request: Request, action: str, reason: str) -> None:
    """Record a refused IP block/unblock in the forced DB audit sink.

    A caller without ``admin.security.ipblock`` used to receive a uniform
    401/403 with no operator-trail row, while every successful block/unblock
    writes a forced ``security.ip.*`` row. Emit one failed row with a single
    fixed reason: never the submitted IP, the admin-supplied ban reason or a
    raw client IP, and a failed audit write must never turn the refusal into
    a 500.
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
            # Ungated/unauthenticated denials still get an audit row; 0 marks
            # "no resolvable admin" without dropping the record.
            admin_id or 0,
            action,
            "ip_address",
            None,
            {"reason": reason},
            status="failed",
        )
    except Exception:
        logger.warning("Failed to record IP block/unblock denial audit", exc_info=True)


def _audit_username_ban_denial(request: Request, action: str, reason: str) -> None:
    """Record a refused banned-username mutation in the forced DB audit sink.

    A caller without ``admin.security.usernames`` used to receive a uniform
    401/403 with no operator-trail row, while a successful add/remove writes
    the same ``security.username_ban.*`` action through the shared audit sink.
    Emit one failed row with a single fixed reason: never the submitted pattern
    or admin-supplied ban reason, nor a raw client IP, and a failed audit write
    must never turn the refusal into a 500.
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
            # Ungated/unauthenticated denials still get an audit row; 0 marks
            # "no resolvable admin" without dropping the record.
            admin_id or 0,
            action,
            "banned_username",
            None,
            {"reason": reason},
            status="failed",
        )
    except Exception:
        logger.warning("Failed to record banned-username denial audit", exc_info=True)


def _serialize_access_token(token) -> AccessTokenResponse:
    # Build the payload as a dict so the free-text columns can be scrubbed on
    # read before the response model is constructed (see constants above).
    data = {
        "id": str(token.id),
        "name": token.name,
        "description": token.description,
        "created_by": str(token.created_by) if token.created_by is not None else None,
        "created_at": token.created_at,
        "first_used_at": token.first_used_at,
        "last_used_at": token.last_used_at,
        "last_used_ip_address": token.last_used_ip_address,
        "last_used_user_agent": token.last_used_user_agent,
        "last_used_path": token.last_used_path,
        "expires_at": token.expires_at,
        "scope_mode": token.scope_mode,
        "use_count_total": token.use_count_total,
        "distinct_ip_count": token.distinct_ip_count,
        "denied_count_total": token.denied_count_total,
        "revoked": token.revoked,
        "revoked_at": token.revoked_at,
        "revoked_by": str(token.revoked_by) if token.revoked_by is not None else None,
    }
    for field in _ACCESS_TOKEN_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return AccessTokenResponse(**data)


def _serialize_access_token_event(event) -> AccessTokenUsageEventResponse:
    """Serialize one usage event, redacting client-controlled free text."""
    data = {
        "id": str(event["id"]),
        "used_at": event["used_at"],
        "ip_address": event["ip_address"],
        "method": event["method"],
        "path": event["path"],
        "user_agent": event["user_agent"],
        "allowed": event["allowed"],
        "scope_match": event["scope_match"],
        "reject_reason": event["reject_reason"],
    }
    for field in _ACCESS_TOKEN_EVENT_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return AccessTokenUsageEventResponse(**data)


def _serialize_access_token_scope(scope) -> AccessTokenScopeResponse:
    data = {
        "id": str(scope["id"]),
        "scope_type": scope["scope_type"],
        "value": scope["value"],
        "created_by": str(scope["created_by"])
        if scope.get("created_by") is not None
        else None,
        "created_at": scope["created_at"],
    }
    for field in _ACCESS_TOKEN_SCOPE_TEXT_FIELDS:
        if field in data:
            data[field] = redact_secrets(data[field])
    return AccessTokenScopeResponse(**data)


@router.get(
    "/security/blocked-ips",
    response_model=List[BlockedIPResponse],
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_blocked_ips(
    request: Request,
    limit: int = Query(200, ge=1, le=_MAX_SECURITY_LIST_LIMIT),
    offset: int = Query(0, ge=0, le=_MAX_SECURITY_LIST_OFFSET),
):
    """
    Retrieve a bounded page of currently blocked IP addresses.
    """
    check_host_restriction(request)
    require_admin_permission(request, "admin.security.ipblock")
    from src.core import auth

    items = []
    for ip in auth.get_blocked_ips(limit=limit, offset=offset):
        data = dict(ip)
        # blocked_by is the blocking admin's snowflake id; stringify it so the
        # response keeps the project-wide "ids are strings in JSON" contract.
        data["blocked_by"] = (
            str(data["blocked_by"]) if data.get("blocked_by") is not None else None
        )
        for field in _BLOCKED_IP_TEXT_FIELDS:
            if field in data:
                data[field] = redact_secrets(data[field])
        items.append(BlockedIPResponse(**data))
    return items


@router.post(
    "/security/block-ip",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def block_ip(request: Request, body: IPBlockRequest):
    """
    Block a specific IP address from accessing the platform.
    """
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.security.ipblock")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_ip_denial(request, "security.ip.block", "ip_block_denied")
        raise
    from src.core import auth

    auth.block_ip(body.ip_address, body.reason, admin_id, body.duration_hours)
    log_admin_mutation(
        request,
        admin_id,
        "security.ip.block",
        "ip_address",
        None,
        {
            "ip_address": body.ip_address,
            "reason": body.reason,
            "duration_hours": body.duration_hours,
        },
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.ip.block",
        "ip_address",
        details={
            "ip_address": body.ip_address,
            "reason": body.reason,
            "duration_hours": body.duration_hours,
        },
    )
    return SuccessResponse(success=True, message=None)


@router.get(
    "/security/access-tokens",
    response_model=List[AccessTokenResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def list_access_tokens(
    request: Request,
    include_revoked: bool = True,
    limit: int = Query(200, ge=1, le=_MAX_SECURITY_LIST_LIMIT),
    offset: int = Query(0, ge=0, le=_MAX_SECURITY_LIST_OFFSET),
):
    """
    List a bounded page of API access tokens created by administrators.
    """
    check_host_restriction(request)
    require_admin_permission(request, "admin.security.tokens")
    from src.core import auth

    tokens = auth.list_api_access_tokens(
        include_revoked=include_revoked, limit=limit, offset=offset
    )
    return [_serialize_access_token(t) for t in tokens]


@router.post(
    "/security/access-tokens",
    response_model=AccessTokenCreateResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        409: {"model": ErrorResponse, "description": "Token name already exists"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_access_token(request: Request, body: AccessTokenCreateRequest):
    """
    Create a new permanent API access token for administrative use.

    The token value is always generated server-side; caller-supplied token
    values are rejected to prevent weak or pre-known credentials.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.tokens")
    if body.token:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": "Token values are generated server-side and cannot be supplied by clients",
                }
            },
        )
    # Creating a token mints and returns a fresh bearer secret just like
    # rotation does. Without the same step-up the rotation gate is trivially
    # bypassable by creating a replacement token instead of rotating one: a
    # stolen admin session + scope is then enough to exfiltrate a usable
    # secret. Placed after the client-token contract guard so that guard
    # still returns its original 400.
    _require_admin_reauth(admin_id, body.confirm_password)
    from src.core import auth

    try:
        token = auth.create_api_access_token(
            body.name,
            admin_id,
            secrets.token_urlsafe(32),
            description=body.description,
            expires_at=validate_token_expiry(body.expires_at),
            scope_mode=body.scope_mode,
        )
    except ValueError as exc:
        reason = str(exc).lower()
        status_code = (
            409
            if "already exists" in reason
            or "too many active api access tokens" in reason
            else 400
        )
        raise HTTPException(
            status_code=status_code,
            detail={"error": {"code": status_code, "message": str(exc)}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.create",
        "access_token",
        int(token.id),
        {"name": body.name, "scope_mode": body.scope_mode},
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.create",
        "access_token",
        target_id=token.id,
        details={"name": body.name, "scope_mode": body.scope_mode},
    )
    return AccessTokenCreateResponse(
        token=token.token or "",
        access_token=_serialize_access_token(token),
    )


@router.get(
    "/security/access-tokens/{token_id}",
    response_model=AccessTokenDetailResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Access token not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_access_token_detail(
    request: Request,
    token_id: SnowflakeIDParam,
    recent_limit: int = Query(100, ge=1, le=1000),
):
    """Get detailed usage and policy information for a specific API access token."""
    check_host_restriction(request)
    require_admin_permission(request, "admin.security.tokens")
    from src.core import auth

    try:
        detail = auth.get_api_access_token_usage(token_id, recent_limit=recent_limit)
    except Exception:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Access token not found"}},
        )

    return AccessTokenDetailResponse(
        access_token=_serialize_access_token(detail["token"]),
        scopes=[_serialize_access_token_scope(scope) for scope in detail["scopes"]],
        recent_events=[
            _serialize_access_token_event(event) for event in detail["recent_events"]
        ],
        top_ips=[AccessTokenUsageIPResponse(**item) for item in detail["top_ips"]],
        top_paths=[
            AccessTokenUsagePathResponse(**item) for item in detail["top_paths"]
        ],
        total_events=detail["total_events"],
        distinct_ip_count=detail["distinct_ip_count"],
        denied_count_total=detail["denied_count_total"],
    )


@router.patch(
    "/security/access-tokens/{token_id}",
    response_model=AccessTokenResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Access token not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def update_access_token(
    request: Request,
    token_id: SnowflakeIDParam,
    body: AccessTokenUpdateRequest,
):
    """Update metadata, expiry, or scope mode for a specific API access token."""
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.tokens")
    # Updating a token can weaken its security policy with a single
    # stolen-session call: scope_mode="none" disables IP-scope
    # enforcement and clear_expiry/expires_at makes the bearer secret
    # live forever (or far longer). That trivially bypasses the
    # fresh-password step-up the secret-minting create/rotate routes
    # and unrevoke already require, so require the same fail-closed
    # step-up before any write. The confirm_password value itself is
    # never logged (see the changed_fields filter below).
    _require_admin_reauth(admin_id, body.confirm_password)
    from src.core import auth

    try:
        token = auth.update_api_access_token(
            token_id,
            admin_id,
            name=body.name,
            description=body.description,
            expires_at=validate_token_expiry(body.expires_at),
            clear_expiry=body.clear_expiry,
            scope_mode=body.scope_mode,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        )
    if not token:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Access token not found"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.update",
        "access_token",
        int(token_id),
        {
            "changed_fields": [
                k
                for k, v in body.model_dump().items()
                if v is not None and k != "confirm_password"
            ]
        },
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.update",
        "access_token",
        target_id=token_id,
        details={
            "name": body.name,
            "description": body.description,
            "expires_at": body.expires_at,
            "clear_expiry": body.clear_expiry,
            "scope_mode": body.scope_mode,
        },
    )
    return _serialize_access_token(token)


@router.post(
    "/security/access-tokens/{token_id}/rotate",
    response_model=AccessTokenCreateResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Access token not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def rotate_access_token(
    request: Request,
    token_id: SnowflakeIDParam,
    body: AccessTokenRotateRequest,
):
    """Rotate an API access token, cloning policy and scopes into a replacement.

    The new token value is always generated server-side; caller-supplied
    values are rejected.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.tokens")
    if body.token:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": "Token values are generated server-side and cannot be supplied by clients",
                }
            },
        )
    # A session is not a fresh credential: require password step-up before
    # minting a replacement bearer secret. Placed after the client-token check
    # so that contract guard still returns its original 400.
    _require_admin_reauth(admin_id, body.confirm_password)
    from src.core import auth

    try:
        token = auth.rotate_api_access_token(
            token_id, admin_id, secrets.token_urlsafe(32)
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        )
    if not token:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Access token not found"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.rotate",
        "access_token",
        target_id=token_id,
        details={"new_token_id": token.id},
    )
    try:
        from src.utils.system_alerts import record_system_alert

        record_system_alert(
            "token_rotated",
            {"token_id": str(token_id), "rotated_by": str(admin_id)},
            source="admin",
            severity="info",
        )
    except Exception as alert_error:
        # The admin action already succeeded; a missing alert is not fatal.
        logger.debug(f"admin security alert failed: {alert_error}")

    log_admin_mutation(
        request,
        admin_id,
        "security.token.rotate",
        "access_token",
        int(token_id),
        {"old_token_id": str(token_id), "new_token_id": str(token.id)},
    )
    return AccessTokenCreateResponse(
        token=token.token or "", access_token=_serialize_access_token(token)
    )


@router.post(
    "/security/access-tokens/{token_id}/scopes",
    response_model=AccessTokenScopeResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Access token not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def add_access_token_scope(
    request: Request,
    token_id: SnowflakeIDParam,
    body: AccessTokenScopeCreateRequest,
):
    """Add an IP or CIDR scope rule to an API access token."""
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.security.tokens")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_access_token_scope_denial(
                request, "security.token.scope.add", "access_token_scope_add_denied"
            )
        raise
    # Editing a token's IP allow-list is the same policy surface the
    # PATCH step-up guards: adding a broad CIDR (or the caller's own IP)
    # to an enforce-mode token widens where its bearer secret may be
    # used from, bypassing that gate. Require the same fail-closed
    # step-up before any write; the value is never logged (the audit
    # rows below record only scope_type/value/scope_id).
    _require_admin_reauth(admin_id, body.confirm_password)
    from src.core import auth

    try:
        scope = auth.add_api_access_token_scope(
            token_id,
            body.scope_type,
            body.value,
            admin_id,
        )
    except ValueError as exc:
        if "not found" in str(exc).lower():
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": str(exc)}},
            )
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.scope.add",
        "access_token",
        int(token_id),
        {
            "scope_id": str(cast(Dict[str, Any], scope)["id"]),
            "scope_type": body.scope_type,
            "value": body.value,
        },
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.scope.add",
        "access_token_scope",
        target_id=scope["id"],
        details={
            "token_id": token_id,
            "scope_type": body.scope_type,
            "value": body.value,
        },
    )
    return _serialize_access_token_scope(scope)


@router.delete(
    "/security/access-tokens/{token_id}/scopes/{scope_id}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Access token scope not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def remove_access_token_scope(
    request: Request,
    token_id: SnowflakeIDParam,
    scope_id: SnowflakeIDParam,
    body: AccessTokenScopeRemoveRequest | None = None,
):
    """Remove an IP or CIDR scope rule from an API access token."""
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.security.tokens")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_access_token_scope_denial(
                request,
                "security.token.scope.remove",
                "access_token_scope_remove_denied",
            )
        raise
    # Removing the last scope rule on an enforce-mode token leaves it
    # scopeless, and the verifier only denies on scope mismatch when
    # scopes exist -- so this DELETE alone disables IP enforcement
    # exactly like PATCH scope_mode="none" does. Require the same
    # fail-closed step-up before any write; the optional body means
    # clients that send no DELETE body receive the uniform 401 step-up
    # error rather than a 422. The value is never logged.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    from src.core import auth

    success = auth.remove_api_access_token_scope(token_id, scope_id, admin_id)
    if not success:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Access token scope not found"}},
        )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.scope.remove",
        "access_token",
        int(token_id),
        {"scope_id": str(scope_id)},
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.scope.remove",
        "access_token_scope",
        target_id=scope_id,
        details={"token_id": token_id},
    )
    return SuccessResponse(success=True, message=None)


@router.post(
    "/security/access-tokens/{token_id}/revoke",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Access token not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def revoke_access_token(
    request: Request,
    token_id: SnowflakeIDParam,
    body: AccessTokenRevokeRequest | None = None,
):
    """
    Revoke a specific API access token.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.tokens")
    # Revoking disables a bearer secret (and every system depending on
    # it) exactly like lock-user/force-logout disable an account, and it
    # is the direct inverse of unrevoke -- which already requires this
    # step-up. Every other token-lifecycle mutation here (create,
    # update, rotate, scope add/remove, unrevoke) enforces the same
    # fail-closed fresh-password check; revoke was the lone sibling a
    # stolen admin session + tokens scope could use without it, e.g. to
    # mass-kill production credentials. Require it before any write; the
    # optional body means older clients receive the uniform 401 step-up
    # error rather than a 422. The value is never logged.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    from src.core import auth

    success = auth.revoke_api_access_token(token_id, admin_id)
    if not success:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Access token not found"}},
        )

    log_admin_mutation(
        request,
        admin_id,
        "security.token.revoke",
        "access_token",
        target_id=token_id,
    )

    # Record as a system alert.
    try:
        from src.utils.system_alerts import record_system_alert

        record_system_alert(
            "token_revoked",
            {"token_id": str(token_id), "revoked_by": str(admin_id)},
            source="admin",
            severity="warning",
        )
    except Exception as alert_error:
        logger.debug(f"admin security warning alert failed: {alert_error}")

    log_admin_mutation(
        request, admin_id, "token.revoke", "access_token", int(token_id), None
    )
    return SuccessResponse(success=True, message=None)


@router.post(
    "/security/access-tokens/{token_id}/unrevoke",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {
            "model": ErrorResponse,
            "description": "Access token not found or not revoked",
        },
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def unrevoke_access_token(
    request: Request,
    token_id: SnowflakeIDParam,
    body: AccessTokenUnrevokeRequest | None = None,
):
    """
    Unrevoke a previously revoked API access token.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.tokens")
    # Unrevoking clears ``revoked`` and restores the exact bearer secret a
    # prior revocation disabled -- often precisely because that secret had
    # leaked. A stolen admin session plus the tokens scope must not be
    # enough to resurrect it, exactly as unlock-user (the inverse of
    # lock-user) and the secret-minting create/rotate routes already
    # require a fresh-password step-up. Require it before any write; the
    # optional body means older clients receive the uniform 401 step-up
    # error rather than a 422.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    from src.core import auth

    success = auth.unrevoke_api_access_token(token_id, admin_id)
    if not success:
        raise HTTPException(
            status_code=404,
            detail={
                "error": {
                    "code": 404,
                    "message": "Access token not found or not revoked",
                }
            },
        )

    log_admin_mutation(
        request,
        admin_id,
        "security.token.unrevoke",
        "access_token",
        target_id=token_id,
    )

    # Record as a system alert.
    try:
        from src.utils.system_alerts import record_system_alert

        record_system_alert(
            "token_unrevoked",
            {"token_id": str(token_id), "unrevoked_by": str(admin_id)},
            source="admin",
            severity="info",
        )
    except Exception as alert_error:
        # The admin action already succeeded; a missing alert is not fatal.
        logger.debug(f"admin security alert failed: {alert_error}")

    log_admin_mutation(
        request,
        admin_id,
        "security.token.unrevoke",
        "access_token",
        int(token_id),
        None,
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.token.unrevoke",
        "access_token",
        target_id=token_id,
    )
    return SuccessResponse(success=True, message=None)


@router.delete(
    "/security/unblock-ip/{ip_address:path}",
    response_model=SuccessResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def unblock_ip(request: Request, ip_address: str):
    """
    Remove an IP address from the blocklist.
    """
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.security.ipblock")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_ip_denial(request, "security.ip.unblock", "ip_unblock_denied")
        raise
    import ipaddress

    candidate = ip_address.strip()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid IP address"}},
        )
    from src.core import auth

    auth.unblock_ip(candidate)
    log_admin_mutation(
        request,
        admin_id,
        "security.ip.unblock",
        "ip_address",
        None,
        {"ip_address": candidate},
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.ip.unblock",
        "ip_address",
        details={"ip_address": candidate},
    )
    return SuccessResponse(success=True, message=None)


@router.get(
    "/security/banned-usernames",
    response_model=List[BannedUsernameResponse],
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_banned_usernames(
    request: Request,
    limit: int = Query(200, ge=1, le=_MAX_SECURITY_LIST_LIMIT),
    offset: int = Query(0, ge=0, le=_MAX_SECURITY_LIST_OFFSET),
):
    """
    Retrieve a bounded page of banned username patterns.
    """
    check_host_restriction(request)
    require_admin_permission(request, "admin.security.usernames")
    from src.core import admin

    items = []
    for p in admin.get_banned_usernames(limit=limit, offset=offset):
        row = cast(Any, p)
        data: Dict[str, Any] = (
            dict(vars(row)) if hasattr(row, "__dict__") else dict(row)
        )
        # ``reason`` is admin-supplied free text stored verbatim by the core;
        # scrub it on read so a credential in a historical row cannot leak.
        for field in _BANNED_USERNAME_TEXT_FIELDS:
            if field in data:
                data[field] = redact_secrets(data[field])
        items.append(BannedUsernameResponse(**data))
    return items


@router.post(
    "/security/banned-usernames",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def add_banned_username(request: Request, body: BannedUsernameCreate):
    """
    Add a new pattern to the list of banned usernames.
    """
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.security.usernames")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_username_ban_denial(
                request, "security.username_ban.add", "username_ban_add_denied"
            )
        raise
    from src.core import admin

    admin.add_banned_username(body.pattern, body.reason or "", admin_id, body.is_regex)
    log_admin_mutation(
        request,
        admin_id,
        "security.username_ban.add",
        "banned_username",
        None,
        {
            "pattern": body.pattern,
            "reason": body.reason or "",
            "is_regex": body.is_regex,
        },
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.username.ban",
        "banned_username",
        details={
            "pattern": body.pattern,
            "reason": body.reason,
            "is_regex": body.is_regex,
        },
    )
    return SuccessResponse(success=True, message=None)


@router.delete(
    "/security/banned-usernames/{pattern_id}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def remove_banned_username(request: Request, pattern_id: SnowflakeIDParam):
    """
    Remove a pattern from the list of banned usernames.
    """
    check_host_restriction(request)
    try:
        admin_id = require_admin_permission(request, "admin.security.usernames")
    except HTTPException as exc:
        if exc.status_code in (401, 403):
            _audit_username_ban_denial(
                request, "security.username_ban.remove", "username_ban_remove_denied"
            )
        raise
    from src.core import admin

    admin.remove_banned_username(pattern_id)
    log_admin_mutation(
        request,
        admin_id,
        "security.username_ban.remove",
        "banned_username",
        int(pattern_id),
        None,
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.username.unban",
        "banned_username",
        target_id=pattern_id,
    )
    return SuccessResponse(success=True, message=None)


async def _close_revoked_user_gateway_connections(user_id: int, reason: str) -> None:
    """Server-side half of a per-user session revocation.

    A ``SECURITY_LOGOUT`` frame only asks a well-behaved client to disconnect;
    until the socket is actually closed it stays authenticated and usable on
    the server. The site-wide logout route already calls
    ``close_all_connections()`` -- per-user revocation (force-logout, account
    lock) must close that user's sockets too. Non-raising: the DB write that
    revoked the sessions has already succeeded, so a gateway failure must not
    turn a completed revocation into a 500.
    """
    try:
        from src.api.websocket import get_dispatcher, is_setup as ws_is_setup

        if ws_is_setup():
            await get_dispatcher().close_user_connections(
                user_id=user_id,
                reason=reason,
            )
    except Exception:
        logger.warning(
            "Failed to close gateway connections for revoked user %s",
            user_id,
            exc_info=True,
        )


@router.post(
    "/security/force-logout",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid user ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def force_logout(request: Request, body: ForceLogoutRequest):
    """
    Immediately invalidate all active sessions for a specific user.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.sessions")
    # Session revocation disables another account exactly like lock-user, so a
    # stolen admin session plus a scope is not enough. Require the same
    # fresh-password step-up the sibling access-token create/rotate routes in
    # this module enforce, before parsing the target or issuing any write. The
    # gate reuses the account-scoped, time-bounded (15-minute) password budget
    # and fails closed: missing, wrong, errored and over-budget confirmations
    # are all denied with a uniform public error.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    try:
        # SECURITY: bind the caller-supplied target id through the strict
        # snowflake gate (parse_id) before ANY write. A bare ``int()`` laundered
        # a non-int-shaped token (True->1, 5.9->5, "٤٢"->42) into a DIFFERENT
        # user for the session revocation. parse_id is the shared ASCII-only
        # gate that rejects bools, fractions and homoglyphs with a 400 (via the
        # ValueError catch below) before the DB write runs -- fail closed.
        uid = parse_id(body.user_id, "user_id")
        # force-logout revokes every session for its target, disabling that
        # account's access in exactly the same way as lock-user. It shares the
        # admin.security.sessions scope with lock-user/unlock-user, both of
        # which refuse an admin target at or above the actor's role position.
        # Without the same gate here, any holder of that scope could revoke a
        # superior admin's sessions (or its own), bypassing the hierarchy every
        # other admin-targeting mutation honours. Mirror lock/unlock: refuse
        # upward/equal/self targets and re-assert the hierarchy as the write
        # executes.
        import src.api as api

        from .users.admin_users import (
            _assert_hierarchy_at_write,
            _can_manage_admin_at,
            _load_admin_hierarchy,
        )

        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database not available"}},
            )
        hierarchy = _load_admin_hierarchy(db, int(admin_id), uid)
        if hierarchy["target_exists"] and not _can_manage_admin_at(
            int(admin_id), uid, hierarchy["current_pos"], hierarchy["target_pos"]
        ):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Cannot force logout admins at or above your own position",
                    }
                },
            )
        if hierarchy["target_exists"]:
            _assert_hierarchy_at_write(db, int(admin_id), uid)

        from src.core import auth

        auth.logout_all(uid)
        log_admin_mutation(
            request,
            admin_id,
            "security.session.force_logout",
            "user",
            target_id=uid,
        )
        # Broadcast via WebSocket
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event
            from src.core.events.types import EventType

            if ws_is_setup():
                event = Event(
                    event_type=EventType.SECURITY_LOGOUT,
                    data={"user_id": str(uid), "message": "Security logout"},
                )
                await get_dispatcher().dispatch_event(event, [uid])
        except Exception:
            logger.warning(
                "Failed to broadcast force-logout WebSocket event", exc_info=True
            )
        # The frame above is only a client-side hint: close the sockets on the
        # server as well, mirroring the site-wide logout route.
        await _close_revoked_user_gateway_connections(uid, "Security logout")

        try:
            from src.utils.system_alerts import record_system_alert

            record_system_alert(
                "user_sessions_killed",
                {"user_id": str(uid), "initiated_by": str(admin_id)},
                source="admin",
                severity="warning",
                target_path=f"#user-{uid}",
            )
        except Exception as alert_error:
            logger.debug(f"admin user alert failed: {alert_error}")

        log_admin_mutation(
            request,
            admin_id,
            "security.revoke_sessions",
            "user",
            uid,
            {"reason": "force_logout"},
        )
        return SuccessResponse(success=True, message=None)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid user ID"}},
        )


@router.post(
    "/security/lock-user",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid user ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_lock_user(request: Request, body: UserLockRequest):
    """
    Lock a user account, preventing all access for a specified duration.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.sessions")
    # Locking sets account_locked = 1 (permanently, if no duration) and logs
    # out every session: it disables another account at least as completely
    # as force-logout, which already requires this step-up. Without it, a
    # stolen admin session plus the scope could lock an account without the
    # fresh password force-logout demands. Require the same fail-closed
    # step-up before parsing the target or issuing any write.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    try:
        # SECURITY: strict snowflake gate on the caller-supplied target id
        # before ANY write; bare ``int()`` laundered bool/float/homoglyph ids
        # (True->1, 5.9->5) into a DIFFERENT user for the lock write.
        uid = parse_id(body.user_id, "user_id")
        # Locking sets account_locked = 1 and logs out every session, i.e. it
        # disables the account. When the target is an admin this is an
        # admin-targeting mutation and must honour the same role-position
        # hierarchy as update/delete/toggle-status, ban/unban and
        # force-password-change. The scope alone is not enough: a low-position
        # holder of admin.security.sessions could otherwise disable a superior
        # admin (or its own account). Mirror force-purge: refuse upward/self
        # locks and re-assert the hierarchy as the write executes.
        import src.api as api

        from .users.admin_users import (
            _assert_hierarchy_at_write,
            _can_manage_admin_at,
            _load_admin_hierarchy,
        )

        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database not available"}},
            )
        hierarchy = _load_admin_hierarchy(db, int(admin_id), uid)
        if hierarchy["target_exists"] and not _can_manage_admin_at(
            int(admin_id), uid, hierarchy["current_pos"], hierarchy["target_pos"]
        ):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Cannot lock admins at or above your own position",
                    }
                },
            )
        if hierarchy["target_exists"]:
            _assert_hierarchy_at_write(db, int(admin_id), uid)

        from src.core import admin

        admin.lock_user(uid, body.duration_seconds)
        log_admin_mutation(
            request,
            admin_id,
            "security.session.lock",
            "user",
            target_id=uid,
            details={"duration_seconds": body.duration_seconds},
        )
        # Broadcast logout
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event
            from src.core.events.types import EventType

            if ws_is_setup():
                event = Event(
                    event_type=EventType.SECURITY_LOGOUT,
                    data={"user_id": str(uid), "message": "Account suspended"},
                )
                await get_dispatcher().dispatch_event(event, [uid])
        except Exception:
            logger.warning(
                "Failed to broadcast lock-user WebSocket event", exc_info=True
            )
        # Locking disables the account and logs out every session -- revoke the
        # live gateway sockets too, not just the client-side logout hint.
        await _close_revoked_user_gateway_connections(uid, "Account suspended")

        try:
            from src.utils.system_alerts import record_system_alert

            record_system_alert(
                "user_suspended",
                {
                    "user_id": str(uid),
                    "duration_seconds": body.duration_seconds,
                    "suspended_by": str(admin_id),
                },
                source="admin",
                severity="warning",
                target_path=f"#user-{uid}",
            )
        except Exception as alert_error:
            logger.debug(f"admin user alert failed: {alert_error}")

        log_admin_mutation(
            request,
            admin_id,
            "user.lock",
            "user",
            uid,
            {"duration_seconds": body.duration_seconds},
        )
        return SuccessResponse(success=True, message=None)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid user ID"}},
        )


@router.post(
    "/security/unlock-user",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid user ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_unlock_user(request: Request, body: ForceLogoutRequest):
    """
    Unlock a previously locked user account.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.sessions")
    # Unlocking clears account_locked and re-enables the account: it reverses
    # the lock a higher-position admin placed (often precisely because the
    # account was compromised or abusive). A stolen admin session plus the
    # scope must not be enough to undo that security control, exactly as
    # lock-user and force-logout already require the same fresh-password
    # step-up. Require it before parsing the target or issuing any write;
    # the shared ForceLogoutRequest body already carries the optional
    # confirm_password field, so older clients receive the uniform 401
    # step-up error rather than a 422.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    try:
        # SECURITY: strict snowflake gate on the caller-supplied target id
        # before ANY write; bare ``int()`` laundered bool/float/homoglyph ids
        # (True->1, 5.9->5) into a DIFFERENT user for the unlock write.
        uid = parse_id(body.user_id, "user_id")
        # Unlocking clears account_locked for the target, making it the direct
        # inverse of lock-user. Every other admin-targeting mutation
        # (lock/update/delete/toggle-status, ban/unban, force-password-change,
        # force-purge) refuses a target at or above the actor's role position.
        # Without the same gate here, a low-position holder of
        # admin.security.sessions could re-enable a superior admin that a
        # higher-position admin disabled, or unlock its own account -- bypassing
        # the hierarchy. Mirror lock-user: refuse upward/equal/self unlocks and
        # re-assert the hierarchy as the write executes.
        import src.api as api

        from .users.admin_users import (
            _assert_hierarchy_at_write,
            _can_manage_admin_at,
            _load_admin_hierarchy,
        )

        db = api.get_db()
        if db is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Database not available"}},
            )
        hierarchy = _load_admin_hierarchy(db, int(admin_id), uid)
        if hierarchy["target_exists"] and not _can_manage_admin_at(
            int(admin_id), uid, hierarchy["current_pos"], hierarchy["target_pos"]
        ):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Cannot unlock admins at or above your own position",
                    }
                },
            )
        if hierarchy["target_exists"]:
            _assert_hierarchy_at_write(db, int(admin_id), uid)

        from src.core import admin

        admin.unlock_user(uid)
        log_admin_mutation(request, admin_id, "user.unlock", "user", uid, None)
        log_admin_mutation(
            request,
            admin_id,
            "security.session.unlock",
            "user",
            target_id=uid,
        )
        return SuccessResponse(success=True, message=None)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid user ID"}},
        )


@router.post(
    "/security/logout-all",
    response_model=SuccessResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        429: {"model": ErrorResponse, "description": "Too many confirmation attempts"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def logout_all_users(request: Request, body: LogoutAllRequest | None = None):
    """
    Invalidate all active sessions for every user on the platform.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.security.logout_all")
    # This is the global, irreversible form of force-logout: it revokes every
    # session on the platform and drops every live socket. A stolen admin
    # session plus the scope must not be enough. Require the same fail-closed
    # fresh-password step-up the sibling token create/rotate and force-logout
    # routes use, BEFORE any revocation runs. The body is optional so older
    # clients that post no body receive the uniform 401 step-up error rather
    # than a 422; a wrong, stale or over-budget confirmation is denied too.
    _require_admin_reauth(admin_id, getattr(body, "confirm_password", None))
    from src.core import auth

    auth.logout_all_users()
    log_admin_mutation(
        request, admin_id, "security.revoke_sessions", "system", None, {"scope": "all"}
    )
    log_admin_mutation(
        request,
        admin_id,
        "security.session.logout_all",
        "system",
    )
    try:
        from src.api.websocket import get_dispatcher, is_setup as ws_is_setup

        if ws_is_setup():
            await get_dispatcher().close_all_connections(
                close_code=4004, reason="Security reset"
            )
    except Exception:
        logger.warning(
            "Failed to close WebSocket connections on logout-all", exc_info=True
        )

    try:
        from src.utils.system_alerts import record_system_alert

        record_system_alert(
            "global_session_purge",
            {"initiated_by": str(admin_id)},
            source="admin",
            severity="warning",
        )
    except Exception as alert_error:
        logger.debug(f"admin security warning alert failed: {alert_error}")

    return SuccessResponse(success=True, message=None)
