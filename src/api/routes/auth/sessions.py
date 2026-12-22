from typing import List, Optional
from fastapi import APIRouter, Request, HTTPException, Depends, Query
from fastapi.responses import Response

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import (
    AuthenticationMiddleware,
    get_current_user,
    TokenInfo,
)
from src.api.schemas.auth import (
    LoginResponse,
    SessionResponse,
    RevokeAllSessionsRequest,
    RevokeAllSessionsResponse,
    SensitiveActionConfirm,
    WsTicketResponse,
)
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse
from src.api.routes.users.helpers import require_user_token
from .helpers import _user_to_response, require_user_reauth
from .cookies import (
    clear_session_cookie,
    session_cookie_max_age,
    session_token_for_response,
)
from src.core.auth.exceptions import (
    TokenExpiredError,
    TokenInvalidError,
    UserNotFoundError,
)
from src.utils.net import get_client_ip

from src.core.auth.gateway_revocation import close_user_gateway_connections


def _cookie_csrf_allowed(request: Request) -> bool:
    """Fail-closed cookie-CSRF policy for the session-rotation endpoint."""
    # Duplicated fetch metadata is ambiguous (``get`` returns only the first
    # value) and is a known header-smuggling vector: fail closed on it.
    # Fall back to a single lookup for plain header mappings (unit tests).
    headers = request.headers
    getlist = getattr(headers, "getlist", None)
    if getlist is not None:
        sec_fetch_sites = list(getlist("Sec-Fetch-Site"))
    else:
        value = headers.get("Sec-Fetch-Site")
        sec_fetch_sites = [value] if value else []
    if len(sec_fetch_sites) > 1:
        return False
    sec_fetch_site = sec_fetch_sites[0] if sec_fetch_sites else None
    if sec_fetch_site == "cross-site":
        return False
    # A claimed ``same-origin`` hint is not proof of origin: it is absent for
    # non-browser clients and can be supplied by a header-rewriting proxy.
    # Any presented Origin/Referer must still match the exact CORS allowlist,
    # so a forged header cannot waive the gate. With neither header present
    # the helper returns True, preserving genuine same-origin callers.
    return AuthenticationMiddleware._origin_allowed(request)


router = APIRouter()


def _unambiguous_authorization(request: Request) -> Optional[str]:
    """Return ``Authorization`` only when the request carries exactly one value.

    ``AuthenticationMiddleware`` fails closed on an ambiguous Authorization
    header: two headers, or one comma-joined value, set ``auth_error`` and no
    bearer identity is installed. Starlette's ``Headers.get`` instead returns
    ONLY THE FIRST value. This route reads the credential itself (it does not
    depend on ``get_current_user``), so without the same rule a smuggled
    duplicate would rotate a token the perimeter explicitly refused to trust.
    Mirroring the middleware here keeps validation and action consistent.
    """
    headers = request.headers
    getlist = getattr(headers, "getlist", None)
    if getlist is not None:
        values = list(getlist("Authorization"))
    else:
        value = headers.get("Authorization") if hasattr(headers, "get") else None
        values = [value] if value is not None else []
        # Request doubles may expose ASGI headers without a getlist method.
        scope = getattr(request, "scope", None)
        raw = scope.get("headers") if isinstance(scope, dict) else None
        if raw is not None:
            raw_values = [
                v.decode("latin-1")
                for k, v in raw
                if isinstance(k, (bytes, bytearray))
                and k.lower() == b"authorization"
                and isinstance(v, (bytes, bytearray))
            ]
            if raw_values:
                values = raw_values
    if len(values) > 1 or any(isinstance(v, str) and "," in v for v in values):
        raise HTTPException(
            status_code=401,
            detail={
                "error": {
                    "code": 401,
                    "message": "Multiple Authorization headers",
                }
            },
        )
    return values[0] if values else None


@router.post(
    "/logout",
    response_model=SuccessResponse,
    summary="Logout session",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
# Sync on purpose: session revocation is a blocking DB write. FastAPI runs
# sync handlers in its worker threadpool.
def logout(
    response: Response,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    require_user_token(current_user)
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    if current_user.session_id:
        try:
            auth.revoke_session(current_user.user_id, current_user.session_id)
            logger.info(
                f"User {current_user.user_id} logged out session {current_user.session_id}"
            )
        except Exception as e:
            logger.debug(
                f"Failed to revoke session {current_user.session_id} during logout: {e}"
            )

        # An explicit logout ends the user's presence: a cookie clear does not
        # touch an already-open socket, which stays authenticated server-side.
        close_user_gateway_connections(current_user.user_id, "Logged out")

    # Always clear the HttpOnly cookie so the browser forgets the credential.
    clear_session_cookie(response)

    return SuccessResponse(success=True, message=None)


@router.post(
    "/ws-ticket",
    response_model=WsTicketResponse,
    summary="Mint a single-use WebSocket gateway ticket",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        409: {"model": ErrorResponse, "description": "No underlying session"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_ws_ticket(
    current_user: TokenInfo = Depends(get_current_user),
) -> WsTicketResponse:
    """Issue a short-lived, single-use ticket for the gateway handshake.

    Lets the browser authenticate the WebSocket without exposing its
    long-lived bearer token; the ticket is consumed on first use.
    """
    require_user_token(current_user)
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    if not current_user.session_id:
        raise HTTPException(
            status_code=409,
            detail={
                "error": {
                    "code": 409,
                    "message": "Tickets are only issued for interactive sessions",
                }
            },
        )

    try:
        ticket, expires_in = auth.create_ws_ticket_for_session(
            current_user.user_id, current_user.session_id
        )
    except TokenInvalidError:
        # The mint-time live-owner gate denied this owner (locked or being
        # deleted -- e.g. the lock landed between the middleware check and
        # the mint). That is an authorization refusal, not a server fault:
        # surface it as 403 instead of the generic 500 below.
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Account is not active"}},
        )
    except Exception as e:
        logger.error(f"Failed to mint WS ticket for {current_user.user_id}: {e}")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Failed to mint gateway ticket"}},
        )
    return WsTicketResponse(ticket=ticket, expires_in=expires_in)


@router.post(
    "/refresh",
    response_model=LoginResponse,
    summary="Refresh session token",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired session"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def refresh_session(request: Request, response: Response) -> LoginResponse:
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    auth_header = _unambiguous_authorization(request)
    cookie_token = None
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header[7:]
    else:
        # Cookie-based sessions carry no Authorization header. Cookies are
        # attached automatically, so apply the same CSRF rule as the auth
        # middleware: mutating requests must carry the client marker header.
        from .cookies import get_session_token_from_cookies

        token = cookie_token = get_session_token_from_cookies(request.cookies)
        if cookie_token and (
            request.headers.get("X-Plexichat-Request") != "1"
            or not _cookie_csrf_allowed(request)
        ):
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "CSRF validation failed"}},
            )
    if not token:
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Missing authentication token"}},
        )

    ip_address = get_client_ip(request)
    user_agent = request.headers.get("User-Agent")

    try:
        # Rotation (F3): mint a fresh token and invalidate the old one.
        # The response re-issues the HttpOnly cookie (F4) so the browser
        # and JS storage stay in sync. M9: the rotated token is echoed in
        # the body SOLELY for explicit non-browser opt-in
        # (``X-Plexichat-Token-Mode: bearer``); cookie flows get only the
        # marker plus the session lifetime, with the credential in the
        # re-issued HttpOnly cookie.
        # Thread the request context into rotation so a stolen refresh bearer
        # used from another host cannot force a rotation (N644). When binding
        # is enabled the manager re-checks the presented token's IP/UA against
        # the session's bound indexes before consuming the old token.
        new_token = auth.refresh_session(token, ip_address, user_agent)
        if not new_token:
            raise TokenInvalidError("Invalid or expired session")
        from .cookies import set_session_cookie as _set_cookie

        # Verify the freshly minted token first so the re-issued cookie's
        # Max-Age can track the real session expiry (a trusted device's row
        # outlives the shared expire_hours default).
        token_info = auth.verify_token(new_token, ip_address, user_agent)

        # SEC-226: defense in depth for the cookie-issuance half. verify_token
        # reports the owner's live state on the verdict (get_current_user
        # rejects locked/frozen accounts on every other route), but this route
        # reads the credential itself instead of using that dependency. A
        # suspended / being-deleted owner must never receive a freshly minted
        # bearer AND a new HttpOnly cookie from a refresh, even if the manager
        # gate is bypassed by an alternate auth provider. Fail closed on an
        # unknown deletion state, matching the verifier and gateway paths.
        if token_info.account_locked or str(
            token_info.deletion_status or "active"
        ).lower() not in ("active", "none", ""):
            raise TokenInvalidError("Account is not active")

        user = auth.get_user(token_info.user_id)
        if not user:
            raise UserNotFoundError("User not found")

        max_age = session_cookie_max_age(getattr(token_info, "expires_at", None))
        _set_cookie(response, new_token, max_age=max_age)

        return LoginResponse(
            status="success",
            token=session_token_for_response(request, new_token),
            user=_user_to_response(user),
            expires_in=max_age,
        )
    except (TokenInvalidError, TokenExpiredError):
        logger.warning("Session refresh failed: invalid or expired token")
        raise HTTPException(
            status_code=401,
            detail={"error": {"code": 401, "message": "Invalid or expired session"}},
        )
    except Exception as e:
        logger.error(f"Unexpected error in refresh_session: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/sessions",
    response_model=List[SessionResponse],
    summary="List active sessions",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_sessions_list(
    current_user: TokenInfo = Depends(get_current_user),
    # SECURITY: the session table is attacker-growable (every login
    # mints a row) and each row's IP/UA is decrypted for the response.
    # Bound both the page size and how deep a caller may page so one
    # listing cannot materialize every session. The no-limit internal
    # path used by revoke-all is untouched.
    limit: int = Query(200, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
) -> List[SessionResponse]:
    require_user_token(current_user)
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        sessions = auth.get_sessions(current_user.user_id, limit=limit, offset=offset)
        return [
            SessionResponse(
                id=SnowflakeID(s.id),
                device_id=getattr(s, "device_id", None),
                ip_address=getattr(s, "ip_address", None),
                user_agent=getattr(s, "user_agent", None),
                created_at=getattr(s, "created_at", 0),
                expires_at=getattr(s, "expires_at", 0),
                last_activity=getattr(s, "last_activity", 0),
                current=s.id == current_user.session_id,
            )
            for s in sessions
        ]
    except Exception as e:
        logger.error(
            f"Failed to list sessions for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/sessions/{session_id}",
    response_model=SuccessResponse,
    summary="Revoke session",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid session ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Session not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def revoke_session(
    session_id: SnowflakeID,
    current_user: TokenInfo = Depends(get_current_user),
    response: Response = None,  # type: ignore[assignment]  # injected by FastAPI
    body: SensitiveActionConfirm | None = None,
) -> SuccessResponse:
    require_user_token(current_user)
    # A stolen session must not be able to revoke the owner's other sessions
    # (lock-out / cover-the-tracks). Confirm the ACTOR's password first; the
    # optional body keeps older clients on the uniform 401, not a 422. The id
    # is a path param and is only touched after this gate.
    require_user_reauth(current_user.user_id, getattr(body, "confirm_password", None))
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        auth.revoke_session(current_user.user_id, int(session_id))
        logger.info(f"User {current_user.user_id} revoked session {session_id}")
        # Revoking the caller's OWN session ends this browser's credential, so
        # drop the HttpOnly cookie exactly like logout/revoke-all. Otherwise the
        # dead token stays in the jar -- and the rolling-cookie middleware even
        # re-issues it with a fresh Max-Age on this very response -- until it
        # expires server-side. Revoking another device must leave this cookie
        # alone.
        if (
            response is not None
            and current_user.session_id
            and int(session_id) == int(current_user.session_id)
        ):
            clear_session_cookie(response)
        return SuccessResponse(success=True, message=None)
    except UserNotFoundError:
        logger.warning(
            f"Session {session_id} not found for user {current_user.user_id}"
        )
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Session not found"}},
        )
    except Exception as e:
        logger.error(
            f"Failed to revoke session {session_id} for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/sessions/revoke-all",
    response_model=RevokeAllSessionsResponse,
    summary="Revoke all sessions",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def revoke_all_sessions(
    body: RevokeAllSessionsRequest,
    response: Response,
    current_user: TokenInfo = Depends(get_current_user),
) -> RevokeAllSessionsResponse:
    require_user_token(current_user)
    # Site-wide-for-this-account revocation: same reasoning as the single
    # revoke above. Gate on the actor's live password before listing sessions.
    require_user_reauth(current_user.user_id, body.confirm_password)
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    except_current = body.except_current

    try:
        sessions = auth.get_sessions(current_user.user_id)
        bulk_revoke = getattr(auth, "revoke_sessions_bulk", None)
        if bulk_revoke is not None:
            # One UPDATE + one cache invalidation + one audit/alert for the
            # whole batch instead of repeating those writes per session.
            revoked = bulk_revoke(
                current_user.user_id,
                [s.id for s in sessions],
                except_session_id=(current_user.session_id if except_current else None),
            )
        else:  # pragma: no cover - fallback for alternate auth providers
            revoked = 0
            for s in sessions:
                if except_current and s.id == current_user.session_id:
                    continue
                try:
                    auth.revoke_session(current_user.user_id, s.id)
                    revoked += 1
                except Exception as e:
                    logger.debug(
                        f"Failed to revoke session {s.id} for user {current_user.user_id}: {e}"
                    )

        logger.info(
            f"User {current_user.user_id} revoked {revoked} sessions (except_current={except_current})"
        )
        if not except_current or not current_user.session_id:
            # Every session was revoked: close their live gateway sockets too.
            # With except_current plus a real current session the surviving
            # socket cannot be distinguished (connections record only a gateway
            # session id, not the auth-session id), so do not blanket-close it.
            close_user_gateway_connections(current_user.user_id, "All sessions revoked")
            # The current session was revoked — drop the browser cookie too.
            clear_session_cookie(response)
        return RevokeAllSessionsResponse(success=True, revoked_count=revoked)
    except Exception as e:
        logger.error(
            f"Failed to revoke all sessions for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
