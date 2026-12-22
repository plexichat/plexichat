"""
Admin authentication routes.
"""

from fastapi import APIRouter, HTTPException, Request
from src.api.schemas.admin import (
    AdminLoginRequest,
    AdminLoginResponse,
    OTPVerifyRequest,
    AdminChangePasswordRequest,
    AdminForcePasswordChangeRequest,
    AdminSecurityStatusResponse,
    AdminOTPSetupBeginRequest,
    AdminOTPDisableRequest,
    AdminBackupCodesResponse,
)
from src.api.schemas.common import SuccessResponse, ErrorResponse
from src.core.security.hardening import HardeningViolation, parse_id
from ._audit import log_admin_mutation
from .utils import (
    check_host_restriction,
    get_admin_from_token,
    require_admin_permission,
)
from .security import _require_admin_reauth
import src.api as api
import utils.logger as logger

router = APIRouter()


# The admin OTP core deliberately returns fine-grained errors (reused TOTP code,
# reused backup code, missing secret, ...) so operators and regression tests can
# tell the branches apart. Echoing them verbatim to an unauthenticated caller is
# a factor-state oracle: "Code already used" confirms a presented code was once
# valid. The user-facing 2FA route already answers every code failure uniformly;
# do the same here at the trust boundary. The detailed string stays available
# internally for logs and tests.
_ADMIN_OTP_PUBLIC_ERROR = "Invalid OTP code"
_ADMIN_OTP_DISABLE_PUBLIC_ERROR = "Invalid OTP or password"
_ADMIN_OTP_THROTTLE_ERROR = "Too many OTP attempts; try again later"

# The login core likewise returns account-state-specific strings ("Invalid
# credentials" for a missing admin or bad password, "Insecure password hash on
# file; contact operator" for a legacy credential, and two different throttle
# messages for the per-IP vs account-scoped lockouts). An unauthenticated caller
# could enumerate admin usernames and learn their state from the response text.
# The public user-login route already answers every such failure uniformly; do
# the same here. The detailed reason stays in the internal audit log and in the
# core regression tests.
_ADMIN_LOGIN_PUBLIC_ERROR = "Invalid credentials"
_ADMIN_LOGIN_THROTTLE_ERROR = "Too many login attempts; try again later"


def _otp_failure(error: str | None) -> HTTPException:
    """Public, uniform HTTP failure for every admin OTP verification error."""
    if error and "Too many OTP attempts" in error:
        return HTTPException(
            status_code=429,
            detail={"error": {"code": 429, "message": _ADMIN_OTP_THROTTLE_ERROR}},
        )
    return HTTPException(
        status_code=401,
        detail={"error": {"code": 401, "message": _ADMIN_OTP_PUBLIC_ERROR}},
    )


@router.post(
    "/login",
    response_model=AdminLoginResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid credentials"},
        429: {"model": ErrorResponse, "description": "Too many login attempts"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_login(request: Request, login_data: AdminLoginRequest):
    """
    Authenticate an administrator.

    Performs multi-step authentication including password verification and
    optional 2FA (TOTP) setup or verification based on server configuration.
    """
    check_host_restriction(request)
    from src.core import admin

    try:
        from src.utils.net import get_client_ip

        client_ip = get_client_ip(request) or "unknown"
        result = admin.login(login_data.username, login_data.password, client_ip)

        # SECURITY: audit every login attempt (success and failure)
        # so that brute-force campaigns and credential-stuffing are
        # visible in the *queryable* admin audit trail.
        #
        # Every failed core login result leaves ``user_id`` at its None
        # default, so the old ``if ... result.user_id`` gate silently
        # dropped all rejected attempts. Route failures through the shared
        # privileged sink instead of a bespoke best-effort logger call:
        # that sink forces the row into the DB audit table even when an
        # operator has switched to file-only audit logging.
        try:
            from src.core.admin.logging import get_admin_logger
            from src.core.admin.permissions import log_admin_action

            _admin_db = api.get_db()
            _login_ok = bool(result.success and result.token)
            if _admin_db is not None:
                if _login_ok:
                    get_admin_logger().log_login(
                        _admin_db,
                        # A successful login always carries the actor; 0 keeps
                        # the audit row writable if a backend omits it.
                        admin_id=result.user_id or 0,
                        success=True,
                        ip_address=client_ip,
                    )
                else:
                    log_admin_action(
                        _admin_db,
                        result.user_id or 0,
                        "login",
                        "admin_user",
                        result.user_id,
                        None,
                        client_ip,
                        status="failed",
                    )
        except Exception:
            logger.warning("Failed to record admin login audit", exc_info=True)

        if not result.success:
            # Log the detailed core reason for operators, but never let it reach
            # the caller: the failure's text/status must not reveal whether the
            # username exists, is locked out, or carries a legacy credential.
            logger.warning(
                "Admin login rejected for %r: %s",
                logger.mask_string(login_data.username),
                result.error,
            )
            if result.rate_limited:
                raise HTTPException(
                    status_code=429,
                    detail={
                        "error": {"code": 429, "message": _ADMIN_LOGIN_THROTTLE_ERROR}
                    },
                )
            raise HTTPException(
                status_code=401,
                detail={"error": {"code": 401, "message": _ADMIN_LOGIN_PUBLIC_ERROR}},
            )
        if result.token:
            response = AdminLoginResponse(status="success", token=result.token)
            if result.requires_password_change:
                response.requires_password_change = True
                response.message = "Password change required"
            return response
        if result.requires_otp_setup:
            return AdminLoginResponse(
                status="otp_setup_required",
                admin_id=str(result.user_id),
                otp_secret=result.otp_secret,
                otp_qr_uri=result.otp_qr_uri,
                message="OTP setup required",
                challenge_token=result.challenge_token,
            )
        if result.requires_otp_verify:
            return AdminLoginResponse(
                status="otp_required",
                admin_id=str(result.user_id),
                message="OTP required",
                challenge_token=result.challenge_token,
            )
        return AdminLoginResponse(status="success", token=result.token)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/verify-otp",
    response_model=AdminLoginResponse,
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid request data or admin ID",
        },
        401: {"model": ErrorResponse, "description": "Invalid OTP code"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def verify_otp(request: Request, otp_data: OTPVerifyRequest):
    """
    Verify a TOTP code for admin login or setup.

    Validates the provided code against the challenge token to complete authentication.
    """
    check_host_restriction(request)
    from src.core import admin

    try:
        try:
            admin_id = int(otp_data.admin_id)
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid admin ID"}},
            )
        result = (
            admin.verify_otp_setup(admin_id, otp_data.code, otp_data.challenge_token)
            if otp_data.is_setup
            else admin.verify_otp(admin_id, otp_data.code, otp_data.challenge_token)
        )
        if not result.success:
            # A rejected admin OTP challenge (invalid/expired or replayed
            # token, wrong code, reused code or exhausted budget) is a
            # security-relevant second-factor refusal. The route used to
            # answer 401/429 with only the uniform public error, leaving no
            # operator-trail row. Emit a failed privileged action through the
            # shared forced sink, with a fixed reason only: no submitted
            # code, challenge token, email or raw IP.
            try:
                from src.core.admin.permissions import log_admin_action

                _otp_db = api.get_db()
                if _otp_db is not None:
                    log_admin_action(
                        _otp_db,
                        admin_id,
                        "otp_verify",
                        "admin_user",
                        admin_id,
                        {"reason": "otp_challenge_rejected"},
                        status="failed",
                    )
            except Exception:
                logger.warning("Failed to record admin OTP audit", exc_info=True)
            raise _otp_failure(result.error)

        response = AdminLoginResponse(status="success", token=result.token)
        if result.requires_password_change:
            response.requires_password_change = True
            response.message = "Password change required"

        return response
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"OTP error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/logout",
    response_model=SuccessResponse,
    responses={
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_logout(request: Request):
    """
    Invalidate an administrator session.

    Revokes the current access token and clears associated session data.
    """
    check_host_restriction(request)
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        from src.core import admin

        admin.logout(auth_header[7:])
    return SuccessResponse(success=True, message="Logged out successfully")


@router.post(
    "/auth/change-password",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_change_password(request: Request, body: AdminChangePasswordRequest):
    """
    Change the password for the current administrator.

    Requires verification of the current password before applying the new one.
    """
    check_host_restriction(request)
    # Any authenticated admin may change their *own* password; requiring
    # ``admin.edit`` here locked out accounts that were flagged
    # force_password_change on first login but do not hold that scope. The
    # current password is still verified by ``admin.change_password``.
    admin_id = get_admin_from_token(request)
    from src.core import admin

    success, message = admin.change_password(
        admin_id, body.current_password, body.new_password
    )
    # A password rotation is a privileged credential mutation (it also revokes
    # every admin session), so it must leave a queryable operator-trail row --
    # for the refusal as well as the success, or a stolen admin session could
    # probe/rotate the credential with nothing in the audit log. Route it
    # through the shared privileged sink; the sink binds the actor to the
    # authenticated request identity, and ``password_change`` is in
    # PRIVILEGE_MUTATING_ACTIONS so the row reaches the DB audit table even
    # under file-only audit configuration.
    try:
        from src.core.admin.permissions import log_admin_action
        from src.utils.net import get_client_ip

        log_admin_action(
            api.get_db(),
            admin_id,
            "password_change",
            "admin_user",
            admin_id,
            None,
            get_client_ip(request) or "unknown",
            status="success" if success else "failed",
        )
    except Exception:
        # Never turn a completed rotation (or its uniform 400) into a 500; the
        # sink already logs its own write failures.
        logger.warning("Failed to record admin password-change audit", exc_info=True)
    if not success:
        raise HTTPException(
            status_code=400, detail={"error": {"code": 400, "message": message}}
        )
    return SuccessResponse(success=True, message="Password changed successfully")


@router.post(
    "/auth/force-password-change/{target_admin_id}",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid admin ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Target admin not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_force_password_change(
    request: Request,
    target_admin_id: str,
    body: AdminForcePasswordChangeRequest | None = None,
):
    """
    Force a specific admin to change their password on next login.

    Requires admin.edit permission (already gated by
    `require_admin_permission`) plus a fresh-password step-up: forcing a
    credential reset on another admin (and revoking their sessions) is a
    privileged mutation a stolen admin session must not perform alone.  The
    actual mutation + audit trail are handled by the service-layer helper so
    route code never touches raw SQL or the audit logger directly.
    """
    check_host_restriction(request)
    current_admin_id = require_admin_permission(request, "admin.edit")

    try:
        from src.core import admin

        try:
            # Route the caller-controlled id through the same ASCII-only,
            # 64-bit-bounded snowflake gate every other id boundary uses.
            # Bare ``int()`` accepted Unicode decimal homoglyphs ("١٢٣",
            # "１２３"), PEP 515 underscores ("1_2" -> 12), signs and values
            # past 2**63-1, so the id that reached the force-password-change
            # lookup could differ from the one an ASCII-only validator (proxy,
            # WAF, log/audit pipeline) read from the same bytes.
            target_id_int = parse_id(target_admin_id, "admin ID")
        except (HardeningViolation, TypeError, ValueError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid admin ID"}},
            )

        # Fresh-password step-up after the id contract (invalid ids keep their
        # 400) and before the service lookup, so an unconfirmed caller cannot
        # use this route as an admin-existence oracle. Missing, wrong and
        # error-path confirmations collapse to one uniform 401.
        _require_admin_reauth(current_admin_id, getattr(body, "confirm_password", None))

        from src.utils.net import get_client_ip

        client_ip = get_client_ip(request) or "unknown"
        success, message = admin.force_password_change(
            acting_admin_id=current_admin_id,
            target_admin_id=target_id_int,
            client_ip=client_ip,
        )
        if not success:
            status_code = (
                404 if "does not exist" in message or "Invalid" in message else 400
            )
            raise HTTPException(
                status_code=status_code,
                detail={"error": {"code": status_code, "message": message}},
            )
        return SuccessResponse(success=True, message=message)
    except HTTPException:
        raise
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid admin ID"}},
        )


@router.get(
    "/auth/security-status",
    response_model=AdminSecurityStatusResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Admin user not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_security_status(request: Request):
    """Return the current admin account security settings and posture."""
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.read")
    from src.core import admin

    status = admin.get_security_status(admin_id)
    if not status:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Admin user not found"}},
        )
    return AdminSecurityStatusResponse(
        admin_id=str(status.admin_id),
        username=status.username,
        email=status.email,
        created_at=status.created_at,
        last_login=status.last_login,
        otp_required=status.otp_required,
        otp_enabled=status.otp_enabled,
        must_setup_otp=status.must_setup_otp,
        backup_codes_remaining=status.backup_codes_remaining,
    )


@router.post(
    "/auth/2fa/begin-setup",
    response_model=AdminLoginResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_begin_otp_setup(request: Request, body: AdminOTPSetupBeginRequest):
    """Start a new OTP setup flow for the current admin account."""
    check_host_restriction(request)
    admin_id = get_admin_from_token(request)
    from src.core import admin

    result = admin.begin_otp_setup(admin_id, body.current_password)
    if not result.success:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": result.error or "Failed to begin OTP setup",
                }
            },
        )
    return AdminLoginResponse(
        status="otp_setup_required",
        admin_id=str(result.user_id),
        otp_secret=result.otp_secret,
        otp_qr_uri=result.otp_qr_uri,
        challenge_token=result.challenge_token,
        message="OTP setup started",
    )


@router.post(
    "/auth/2fa/disable",
    response_model=SuccessResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_disable_otp(request: Request, body: AdminOTPDisableRequest):
    """Disable OTP for the current admin after password and OTP verification."""
    check_host_restriction(request)
    admin_id = get_admin_from_token(request)
    from src.core import admin

    success, message = admin.disable_otp(admin_id, body.current_password, body.code)
    if not success:
        # Same uniform public message whether the TOTP/backup factor was
        # invalid, already consumed, or the password was wrong.
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": _ADMIN_OTP_DISABLE_PUBLIC_ERROR}},
        )
    # Disabling a second factor is a credential/security-state mutation. The
    # row records actor, action and target only -- never the submitted OTP,
    # backup code or password.
    log_admin_mutation(
        request,
        admin_id,
        "admin_user.otp_disable",
        "admin_user",
        admin_id,
    )
    return SuccessResponse(success=True, message="OTP disabled successfully")


@router.post(
    "/auth/2fa/regenerate-backup-codes",
    response_model=AdminBackupCodesResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_regenerate_backup_codes(
    request: Request, body: AdminOTPSetupBeginRequest
):
    """Regenerate backup codes for the current admin."""
    check_host_restriction(request)
    admin_id = get_admin_from_token(request)
    from src.core import admin

    success, backup_codes, message = admin.regenerate_backup_codes(
        admin_id, body.current_password
    )
    if not success:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": message}},
        )
    # Regenerating recovery codes rotates a credential. The row names the
    # actor and target; the freshly minted codes (and the password) are never
    # forwarded to the audit sink.
    log_admin_mutation(
        request,
        admin_id,
        "admin_user.backup_codes.regenerate",
        "admin_user",
        admin_id,
    )
    return AdminBackupCodesResponse(success=True, backup_codes=backup_codes)
