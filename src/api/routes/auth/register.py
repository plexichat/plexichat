from fastapi import APIRouter, Request, Response, HTTPException

import src.api as api
import utils.logger as logger
from utils.logger import mask_email, mask_string
from src.api.schemas.auth import RegisterRequest, LoginResponse
from src.api.schemas.common import ErrorResponse
from .helpers import _user_to_response
from .cookies import (
    set_session_cookie,
    session_expiry_seconds,
    session_token_for_response,
)
from src.core.auth.exceptions import (
    AuthError,
    UserExistsError,
    InvalidUsernameError,
    InvalidEmailError,
    WeakPasswordError,
)
from src.utils.net import get_client_ip

try:
    import utils.config as config_util
except ImportError:
    config_util = None

router = APIRouter()


@router.post(
    "/register",
    response_model=LoginResponse,
    summary="Register a new user",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid registration data"},
        401: {
            "model": ErrorResponse,
            "description": "Invalid credentials or session expired",
        },
        409: {"model": ErrorResponse, "description": "User already exists"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
# Sync on purpose: registration hashes the password and performs blocking DB
# work. FastAPI runs sync handlers in its worker threadpool.
def register(
    request: Request, response: Response, body: RegisterRequest
) -> LoginResponse:
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    ip_address = get_client_ip(request)
    device_info = {"user_agent": request.headers.get("User-Agent", "unknown")}

    age = body.age
    if age is None and body.age_verified is True:
        # ``age_verified`` is caller-supplied input, not an age attestation.
        # Honouring it fabricates a passing age (``config.get`` is a flat
        # lookup, so the old dotted minimum_age key always fell back to 13)
        # and lets any anonymous caller self-certify through an enabled age
        # gate. Fail closed: only honour the flag when the authoritative
        # server config confirms the gate is OFF; otherwise leave ``age``
        # unset so auth.register() validates the real age/DOB and rejects
        # underage callers.
        auth_cfg = config_util.get("authentication", {}) if config_util else {}
        accounts_cfg = (
            auth_cfg.get("accounts", {}) if isinstance(auth_cfg, dict) else {}
        )
        gate_enabled = (
            bool(accounts_cfg.get("age_gate_enabled", True))
            if isinstance(accounts_cfg, dict)
            else True
        )
        if not gate_enabled:
            age = accounts_cfg.get("minimum_age", 13)

    is_internal = getattr(request.state, "is_internal", False)

    try:
        user = auth.register(
            username=body.username,
            email=body.email,
            password=body.password,
            device_info=device_info,
            ip_address=ip_address,
            age=age,
            dob=body.dob,
            is_internal=is_internal,
        )
    except UserExistsError:
        masked_username = mask_string(body.username)
        masked_email_addr = mask_email(body.email)
        logger.warning(
            f"Registration failed: User '{masked_username}' or email '{masked_email_addr}' already exists"
        )
        raise HTTPException(
            status_code=409,
            detail={
                "error": {
                    "code": 409,
                    "message": "Username or email already exists",
                }
            },
        )
    except (InvalidUsernameError, InvalidEmailError, WeakPasswordError, AuthError) as e:
        masked_username = mask_string(body.username)
        logger.warning(f"Registration failed for '{masked_username}': {e}")

        error_message = str(e)
        if isinstance(e, WeakPasswordError) and config_util:
            guidance_url = (
                config_util.get("authentication", {})
                .get("password", {})
                .get("guidance_url")
            )
            if guidance_url:
                error_message += f" For password guidance, see: {guidance_url}"

        raise HTTPException(
            status_code=400, detail={"error": {"code": 400, "message": error_message}}
        )
    except Exception as e:
        masked_username = mask_string(body.username)
        logger.error(
            f"Unexpected error in register for '{masked_username}': {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": "Internal server error during registration",
                }
            },
        )

    features = api.get_features()
    if features:
        try:
            features.apply_new_user_features(user.id)
        except Exception as fe:
            logger.debug(f"Failed to apply new user features for user {user.id}: {fe}")

    try:
        result = auth.create_session_for_user(
            user_id=user.id,
            device_info=device_info,
            ip_address=ip_address,
            user_agent=request.headers.get("User-Agent"),
        )
    except Exception as le:
        logger.error(f"Auto-login failed after registration for user {user.id}: {le}")
        raise HTTPException(
            status_code=401,
            detail={
                "error": {
                    "code": 401,
                    "message": "Auto-login failed after registration",
                }
            },
        )

    # M9 (same as login): browsers receive the session ONLY via the
    # HttpOnly cookie; the JSON body carries a status marker plus the
    # session lifetime, and the raw token is echoed back solely for
    # non-browser clients that opt in with
    # ``X-Plexichat-Token-Mode: bearer``. (This route never returns
    # two_factor_required: a fresh registration has no 2FA yet.)
    # Mirror the real session expiry (trusted-device rows are longer-lived).
    max_age = session_expiry_seconds(result.session)
    set_session_cookie(response, result.token, max_age=max_age)
    return LoginResponse(
        status="success",
        token=session_token_for_response(request, result.token),
        user=_user_to_response(user),
        expires_in=max_age,
    )
