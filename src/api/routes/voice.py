"""
Voice routes - Voice channel and WebRTC signaling endpoints.
"""

from src.core.security.hardening import parse_id
from src.core.voice.boundaries import (
    DEFAULT_PUBLIC_STUN_URLS,
    sanitize_ice_servers,
    validate_session_id,
)

from typing import List
from fastapi import APIRouter, HTTPException, Depends, status, Request

import utils.logger as logger
from src.core.database.cache import cached
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.request_guards import MISSING_REQUEST
from src.api.routes.users.helpers import authenticated_cache_key
from src.api.schemas.voice import (
    ICEServerConfig,
    ICEServersResponse,
    VoiceChannelInfoResponse,
)
from src.api.schemas.common import ErrorResponse, SnowflakeID

router = APIRouter(prefix="/voice", tags=["Voice"])


def _cross_site_state_change_blocked(request) -> bool:
    """Reject a cross-site GET to the voice-info state change.

    ``GET /voice/channels/{channel_id}/info`` calls
    ``signaling.get_voice_server_info(user_id, channel_id)``, which mints a
    media-plane bearer token and persists it in ``_media_tokens`` (and prunes
    the registry) -- a write behind a read verb. The session cookie is
    SameSite=Lax (still sent on a top-level cross-site navigation) and the
    middleware's cookie-CSRF gate skips GET entirely, so a hostile page could
    force a token mint with a mere navigation. ``Sec-Fetch-Site`` is set by the
    browser and cannot be forged by the attacking page, so denying only the
    ``cross-site`` value closes that navigation path while leaving same-origin
    fetches and non-browser clients (which send no fetch metadata) untouched.
    """
    if request is None:
        return False
    try:
        value = (request.headers.get("sec-fetch-site") or "").strip().lower()
    except Exception:
        return False
    return value == "cross-site"


@router.get(
    "/ice-servers",
    response_model=ICEServersResponse,
    summary="Get ICE servers",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
# The ICE payload embeds per-user TURN credentials derived from
# ``current_user.user_id``. A bot token carries its owner's ``user_id``, so the
# default key (``TokenInfo:<user_id>``) collides with the owner's user session.
# ``authenticated_cache_key`` gives bots a dedicated namespace, and the 2s L1
# tier bounds how long a credential can be served after a config change.
@cached(
    ttl=300,
    prefix="ice_servers",
    key_builder=authenticated_cache_key("ice_servers"),
    l1_ttl=2,
)
async def get_ice_servers(
    current_user: TokenInfo = Depends(get_current_user),
) -> ICEServersResponse:
    """
    Get ICE server configuration for WebRTC.

    Returns STUN and TURN servers with credentials for establishing
    peer-to-peer connections through NAT/firewalls.
    """
    try:
        from src.core.voice import signaling

        # M5: the legacy path routed this bootstrap endpoint through
        # get_voice_server_info(user_id, 0). The sentinel channel 0 made the
        # channel lookup return None, raising NotConnectedError that the old
        # blanket ``except (RuntimeError, Exception)`` swallowed — so this
        # endpoint ALWAYS returned public STUN defaults and configured TURN
        # credentials were never delivered. get_ice_servers() builds exactly
        # the configured list without minting a session/token.
        ice_servers = signaling.get_ice_servers(current_user.user_id)

        # Convert to client format after validating every URL and capping
        # the list length. A malformed config entry can never reach the client.
        sanitized = sanitize_ice_servers(ice_servers)
        out: List[ICEServerConfig] = [
            ICEServerConfig(**entry) for entry in sanitized
        ] or [ICEServerConfig(urls=list(DEFAULT_PUBLIC_STUN_URLS))]

        return ICEServersResponse(ice_servers=out)
    except RuntimeError:
        # Signaling module genuinely not set up: fall back to public STUN
        # defaults so clients can still attempt P2P. Any OTHER exception is
        # a real failure and must surface instead of being masked as
        # "defaults" (that blanket catch hid genuine bugs for years).
        logger.warning(
            f"Voice signaling not initialized; returning default ICE servers for user {current_user.user_id}"
        )
        return ICEServersResponse(
            ice_servers=[
                ICEServerConfig(
                    urls=[
                        "stun:stun.l.google.com:19302",
                        "stun:stun1.l.google.com:19302",
                    ]
                )
            ]
        )


@router.get(
    "/channels/{channel_id}/info",
    response_model=VoiceChannelInfoResponse,
    summary="Get voice channel info",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Not connected or forbidden"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {
            "model": ErrorResponse,
            "description": "Voice signaling service unavailable",
        },
    },
)
async def get_voice_channel_info(
    channel_id: str,
    request: Request = MISSING_REQUEST,
    current_user: TokenInfo = Depends(get_current_user),
) -> VoiceChannelInfoResponse:
    if _cross_site_state_change_blocked(request):
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": "Cross-site state-changing request rejected",
                }
            },
        )
    """
    Get voice channel connection info including ICE servers.
    """
    try:
        try:
            cid = parse_id(channel_id, "channel_id")
        except ValueError:
            logger.warning(
                f"User {current_user.user_id} provided invalid channel ID: {channel_id}"
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        try:
            from src.core.voice import signaling

            info = signaling.get_voice_server_info(current_user.user_id, cid)

            # Convert ICE servers to client format after the same URL gate.
            sanitized = sanitize_ice_servers(info.ice_servers)
            ice_servers: List[ICEServerConfig] = [
                ICEServerConfig(**entry) for entry in sanitized
            ] or [ICEServerConfig(urls=list(DEFAULT_PUBLIC_STUN_URLS))]

            logger.info(
                f"User {current_user.user_id} requested voice info for channel {cid}"
            )
            return VoiceChannelInfoResponse(
                channel_id=SnowflakeID(cid),
                session_id=validate_session_id(info.session_id, "session_id"),
                ice_servers=ice_servers,
                bitrate=info.bitrate,
            )
        except (RuntimeError, Exception) as e:
            if isinstance(e, RuntimeError) and "not initialized" in str(e):
                logger.error(
                    f"Voice signaling service unavailable for user {current_user.user_id}: {e}"
                )
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": {
                            "code": 503,
                            "message": "Voice signaling service currently unavailable",
                        }
                    },
                )
            if isinstance(e, Exception):
                from src.core.voice.exceptions import (
                    ChannelNotFoundError,
                    PermissionDeniedError,
                )

                if isinstance(e, ChannelNotFoundError):
                    logger.warning(
                        f"Voice channel {cid} not found for user {current_user.user_id}"
                    )
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail={"error": {"code": 404, "message": "Channel not found"}},
                    )
                if isinstance(e, PermissionDeniedError):
                    # Agent 34 M6: credential issuance now requires
                    # voice.connect; surface denial as 403 instead of 500.
                    logger.warning(
                        f"User {current_user.user_id} lacks voice.connect "
                        f"for channel {cid}: {e}"
                    )
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail={"error": {"code": 403, "message": "Access denied"}},
                    )
                if "NotConnected" in type(e).__name__:
                    logger.warning(
                        f"User {current_user.user_id} not connected to voice channel {cid}: {e}"
                    )
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail={"error": {"code": 403, "message": "Access denied"}},
                    )

            logger.error(
                f"Unexpected error in get_voice_channel_info for channel {cid} (user: {current_user.user_id}): {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected top-level error in get_voice_channel_info for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
