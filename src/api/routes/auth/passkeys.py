from typing import List, Optional
from fastapi import APIRouter, Request, Response, HTTPException, Depends

import src.api as api
import utils.logger as logger
from utils.logger import mask_string
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.auth import (
    PasskeyRegisterOptionsRequest,
    PasskeyRegisterOptionsResponse,
    PasskeyRegisterRequest,
    PasskeyResponse,
    PasskeyAuthenticateOptionsRequest,
    PasskeyAuthenticateOptionsResponse,
    PasskeyAuthenticateRequest,
    PasskeyRenameRequest,
    LoginResponse,
    SensitiveActionConfirm,
)
from src.api.schemas.common import ErrorResponse, SnowflakeID, SuccessResponse
from src.api.routes.users.helpers import require_user_token
from .helpers import _user_to_response, require_user_reauth
from .cookies import (
    set_session_cookie,
    session_expiry_seconds,
    session_token_for_response,
)
from src.core.auth.exceptions import (
    InvalidCredentialsError,
    AccountLockedError,
    AccountDisabledError,
    EmailNotVerifiedError,
    UserNotFoundError,
)
from src.core.auth.models import AuthStatus
from src.utils.net import get_client_ip

try:
    from src.core.ratelimit.decorators import rate_limit
except ImportError as _passkey_rl_exc:
    rate_limit = None
    # SECURITY: previously this ImportError was silently consumed
    # and ``rate_limit`` was set to ``None``. Every route's decorator
    # then degraded to a no-op identity-function and an attacker
    # could brute-force passkey challenges or replay registration
    # attempts without any backoff. We now (a) log a loud WARNING so
    # operators notice at process startup, and (b) re-raise in any
    # configuration where rate limiting is mandatory (the
    # ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` env-var or the
    # ``rate_limiting.required`` config flag).
    import utils.logger as logger

    logger.critical(
        "PASSKEY RATE_LIMIT IMPORT FAILED: %s. "
        "Passkey routes will run WITHOUT rate limiting. "
        "Install plexichat-ratelimit and restart, OR explicitly "
        "opt-out by setting PLEXICHAT_ALLOW_PASSKEY_NO_RATELIMIT=1. "
        "In production PLEXICHAT_REQUIRE_FAIL_CLOSED=1 will be "
        "respected and the process refuses to start.",
        _passkey_rl_exc,
    )

    import os as _passkey_os
    import utils.config as _passkey_cfg

    try:
        rl_required = bool(_passkey_cfg.get("rate_limiting", {}).get("required", False))
    except Exception:
        rl_required = False

    if rl_required or _passkey_os.environ.get(
        "PLEXICHAT_REQUIRE_FAIL_CLOSED", ""
    ) not in ("", "0"):
        if _passkey_os.environ.get("PLEXICHAT_ALLOW_PASSKEY_NO_RATELIMIT", "") in (
            "1",
            "true",
            "yes",
        ):
            logger.critical(
                "Opted-in to running without passkey rate-limit "
                "via PLEXICHAT_ALLOW_PASSKEY_NO_RATELIMIT."
            )
        else:
            raise RuntimeError(
                "Passkey rate-limit import failed and fail-closed "
                "mode is required; refusing to start."
            ) from _passkey_rl_exc


router = APIRouter()


# Public login-entry refusal. ``/passkeys/authenticate`` is unauthenticated, so
# the fine-grained core reasons (wrong assertion, locked, deletion-scheduled /
# frozen, missing user, unverified email) must all collapse to ONE wire body.
# Otherwise a caller holding a valid assertion can enumerate account state from
# a distinct status/message -- the same existence oracle the other public auth
# routes already normalise. Detailed reasons stay in operator logs only.
_PASSKEY_AUTH_FAILURE_BODY = {
    "error": {"code": 401, "message": "Authentication required"}
}


def _passkey_auth_refusal(reason: str, challenge_id: str) -> HTTPException:
    """Log the internal state reason, return only the uniform public body."""
    # Mask the untrusted challenge identifier: it is credential-adjacent and has
    # no place in a log line, while the reason type keeps the event diagnosable.
    logger.warning(
        "Passkey authentication refused (%s) for challenge '%s'",
        reason,
        mask_string(challenge_id),
    )
    return HTTPException(status_code=401, detail=_PASSKEY_AUTH_FAILURE_BODY)


@router.post(
    "/passkeys/options/register",
    response_model=PasskeyRegisterOptionsResponse,
    summary="Get passkey registration options",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Passkey support not available"},
    },
)
@(rate_limit(requests=5, window_seconds=60) if rate_limit else lambda f: f)
async def passkey_register_options(
    body: Optional[PasskeyRegisterOptionsRequest] = None,
    current_user: TokenInfo = Depends(get_current_user),
) -> PasskeyRegisterOptionsResponse:
    # A bot token's user_id is its human owner; only a real user token may
    # register a credential on the account. Without this guard a leaked bot
    # token could enrol an attacker-controlled passkey and take over the owner.
    require_user_token(current_user)
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        options = auth.generate_passkey_registration_options(
            user_id=current_user.user_id,
            device_name=body.device_name if body else None,
        )

        if not options:
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {
                        "code": 500,
                        "message": "Failed to generate registration options",
                    }
                },
            )

        return PasskeyRegisterOptionsResponse(
            challenge_id=options["challenge_id"],
            options=options["options"],
        )
    except RuntimeError as e:
        logger.warning(f"Passkey registration options unavailable: {e}")
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": 503, "message": "Passkey support not available"}},
        )
    except Exception as e:
        logger.error(f"Passkey registration options failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/passkeys/register",
    response_model=PasskeyResponse,
    summary="Complete passkey registration",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid credential or challenge"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
@(rate_limit(requests=3, window_seconds=60) if rate_limit else lambda f: f)
async def passkey_register(
    body: PasskeyRegisterRequest,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
) -> PasskeyResponse:
    require_user_token(current_user)
    # Enrolling a passkey adds a durable credential that outlives a password
    # change and can be used to sign in: a valid session alone is not proof of
    # the live credential. Verify the ACTOR's password before touching the
    # challenge/credential store so an unconfirmed caller cannot burn or probe
    # a challenge either. Actor id comes from the token, never the body.
    require_user_reauth(current_user.user_id, getattr(body, "confirm_password", None))
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    ip_address = get_client_ip(request)

    try:
        result = auth.verify_passkey_registration(
            user_id=current_user.user_id,
            challenge_id=body.challenge_id,
            credential_response=body.credential,
            ip_address=ip_address,
        )

        if not result:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": "Registration verification failed",
                    }
                },
            )

        return PasskeyResponse(
            id=result["id"],
            credential_id=result["credential_id"],
            device_name=result["device_name"],
            device_type=result["device_type"],
            created_at=result.get("created_at", 0),
            last_used_at=None,
            backed_up=result["backed_up"],
            revoked=False,
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except RuntimeError as e:
        logger.warning(f"Passkey registration unavailable: {e}")
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": 503, "message": "Passkey support not available"}},
        )
    except Exception as e:
        logger.error(f"Passkey registration failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/passkeys/options/authenticate",
    response_model=PasskeyAuthenticateOptionsResponse,
    summary="Get passkey authentication options",
    responses={
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Passkey support not available"},
    },
)
@(rate_limit(requests=10, window_seconds=60) if rate_limit else lambda f: f)
async def passkey_authenticate_options(
    body: PasskeyAuthenticateOptionsRequest,
) -> PasskeyAuthenticateOptionsResponse:
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        options = auth.generate_passkey_authentication_options(username=body.username)

        return PasskeyAuthenticateOptionsResponse(
            challenge_id=options["challenge_id"],
            options=options["options"],
        )
    except RuntimeError as e:
        logger.warning(f"Passkey authentication options unavailable: {e}")
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": 503, "message": "Passkey support not available"}},
        )
    except Exception as e:
        logger.error(f"Passkey authentication options failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/passkeys/authenticate",
    response_model=LoginResponse,
    summary="Complete passkey authentication",
    responses={
        401: {"model": ErrorResponse, "description": "Authentication failed"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Passkey support not available"},
    },
)
@(rate_limit(requests=5, window_seconds=60) if rate_limit else lambda f: f)
async def passkey_authenticate(
    body: PasskeyAuthenticateRequest,
    request: Request,
    response: Response,
) -> LoginResponse:
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    ip_address = get_client_ip(request)
    user_agent = request.headers.get("User-Agent")

    try:
        result = auth.verify_passkey_authentication(
            challenge_id=body.challenge_id,
            credential_response=body.credential,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        if result.status == AuthStatus.TWO_FACTOR_REQUIRED:
            return LoginResponse(
                # Enum-safe wire value (see login.py C1 hardening).
                status=AuthStatus.TWO_FACTOR_REQUIRED.value,
                token=None,
                user=None,
                challenge_token=result.challenge_token,
                methods=result.methods,
                expires_in=result.expires_in,
            )

        # Fail closed: never fall through to "success" with a null token.
        if result.status != AuthStatus.SUCCESS:
            logger.error(f"Unexpected auth status in passkey auth: {result.status!r}")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

        # M9 (same as login): the session goes to browsers ONLY via the
        # HttpOnly cookie (previously this route set NO cookie at all —
        # bearer-only); the body carries a marker plus the session
        # lifetime, with the raw token echoed back solely for explicit
        # non-browser opt-in (``X-Plexichat-Token-Mode: bearer``).
        # Mirror the real session expiry (trusted-device rows are longer-lived).
        max_age = session_expiry_seconds(result.session)
        if result.token:
            set_session_cookie(response, result.token, max_age=max_age)
        return LoginResponse(
            status=AuthStatus.SUCCESS.value,
            token=session_token_for_response(request, result.token),
            user=_user_to_response(result.user) if result.user else None,
            expires_in=max_age,
        )
    except (
        InvalidCredentialsError,
        AccountLockedError,
        AccountDisabledError,
        UserNotFoundError,
        EmailNotVerifiedError,
        ValueError,
    ) as e:
        # A wrong assertion and every account-state failure are one and the same
        # to an unauthenticated caller; only the operator log sees the reason.
        raise _passkey_auth_refusal(type(e).__name__, body.challenge_id)
    except RuntimeError as e:
        logger.warning(f"Passkey authentication unavailable: {e}")
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": 503, "message": "Passkey support not available"}},
        )
    except Exception as e:
        logger.error(f"Passkey authentication failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/passkeys",
    response_model=List[PasskeyResponse],
    summary="List user's passkeys",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
@(rate_limit(requests=30, window_seconds=60) if rate_limit else lambda f: f)
async def list_passkeys(
    current_user: TokenInfo = Depends(get_current_user),
) -> List[PasskeyResponse]:
    require_user_token(current_user)
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        passkeys = auth.list_passkeys(current_user.user_id)
        return [
            PasskeyResponse(
                id=p["id"],
                credential_id=p["credential_id"],
                device_name=p["device_name"],
                device_type=p["device_type"],
                created_at=p["created_at"],
                last_used_at=p["last_used_at"],
                backed_up=p["backed_up"],
                revoked=p["revoked"],
            )
            for p in passkeys
        ]
    except Exception as e:
        logger.error(f"List passkeys failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/passkeys/{passkey_id}",
    response_model=SuccessResponse,
    summary="Revoke a passkey",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Passkey not found"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
@(rate_limit(requests=10, window_seconds=60) if rate_limit else lambda f: f)
async def revoke_passkey(
    passkey_id: SnowflakeID,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
    body: SensitiveActionConfirm | None = None,
) -> SuccessResponse:
    require_user_token(current_user)
    # Removing a passkey destroys a durable sign-in factor: a stolen session
    # alone must not be able to strip the owner's credentials (an MFA
    # downgrade / lock-out that later lets an attacker re-enrol their own).
    # Confirm the ACTOR's password before the id is resolved or the store is
    # touched; the optional body keeps older clients on the uniform 401
    # instead of a 422.
    require_user_reauth(current_user.user_id, getattr(body, "confirm_password", None))
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    ip_address = get_client_ip(request)

    try:
        result = auth.revoke_passkey(
            user_id=current_user.user_id,
            passkey_id=int(passkey_id),
            ip_address=ip_address,
        )

        if not result:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Passkey not found"}},
            )

        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Revoke passkey failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.patch(
    "/passkeys/{passkey_id}",
    response_model=SuccessResponse,
    summary="Rename a passkey",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Passkey not found"},
        429: {"model": ErrorResponse, "description": "Rate limit exceeded"},
    },
)
@(rate_limit(requests=20, window_seconds=60) if rate_limit else lambda f: f)
async def rename_passkey(
    passkey_id: SnowflakeID,
    body: PasskeyRenameRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    require_user_token(current_user)
    auth = api.get_auth()
    if not auth:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        result = auth.rename_passkey(
            user_id=current_user.user_id,
            passkey_id=int(passkey_id),
            new_name=body.name,
        )

        if not result:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Passkey not found"}},
            )

        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Rename passkey failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
