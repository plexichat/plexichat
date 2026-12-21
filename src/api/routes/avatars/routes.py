"""
Avatar route handlers - Endpoints for user avatars and server icons.

Split from the monolithic ``avatars.py`` into single-responsibility modules.
This module owns the HTTP layer (authz, upload, serve, delete) and delegates
validation to :mod:`validation`, caching/storage to :mod:`storage`, and typed
errors to :mod:`errors`.

All public handler names and module-level objects (``router``, the checksum
caches, the invalidation helpers) are re-exported by ``__init__.py`` so the
package remains a drop-in replacement for the old ``src.api.routes.avatars``
module.
"""

from __future__ import annotations
from src.api.request_guards import MAX_AVATAR_UPLOAD, read_upload_capped

from src.core.avatars.manager.upload_guard import (
    content_disposition,
    detect_containers,
    extension_for_content_type,
)

import hashlib
from typing import Optional

from fastapi import (
    APIRouter,
    HTTPException,
    Depends,
    File,
    UploadFile,
    Request,
    Response,
)

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.core.database import invalidate_user_rows
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.avatars import AvatarUploadResponse, IconUploadResponse
from src.api.schemas.common import (
    ErrorResponse,
    SnowflakeIDParam,
    SuccessResponse,
)
import utils.logger as logger

from .errors import AvatarValidationError
from .models import upload_result_from_manager
from .storage import (
    _cache_set_checksum,
    _avatar_checksum_cache,
    _icon_checksum_cache,
    _avatar_absent_cache,
    _icon_absent_cache,
    _user_initials_cache,
    _server_initials_cache,
    _default_svg_cache,
    _user_payload_cache,
    _icon_payload_cache,
    _invalidate_user_avatar_cache,
    _invalidate_server_icon_cache,
)
from .validation import (
    is_serve_safe,
    parse_server_id,
    validate_avatar_upload,
)

# Secret-bearing image responses are served with no-store. CORS is never
# assembled here: the response-policy middleware applies the configured
# origin allowlist to every response, so a handler cannot widen it.
router = APIRouter(tags=["Avatars"])


# The stored ``content_type`` column is written from the client's declared
# multipart type. Even though upload validation and the serve-safety check
# reject SVG / active markup, the HTTP response must not depend on that
# client-controlled value: derive the media type from the bytes actually
# served instead. ``detect_containers`` is the shared classifier already used
# by the upload/serve guards, so the mapping agrees with the format the
# manager re-encoded.
_SERVED_MIME_BY_MARKER: tuple[tuple[str, str], ...] = (
    ("png", "image/png"),
    ("gif", "image/gif"),
    ("jpeg", "image/jpeg"),
    ("webp", "image/webp"),
)


def _served_content_type(payload: bytes) -> str:
    """Return the raster media type implied by ``payload``'s magic bytes.

    Fail closed to ``application/octet-stream``: an unrecognised or
    uninspectable payload is never served as an active document type.
    """
    try:
        markers = detect_containers(payload)
    except Exception:
        return "application/octet-stream"
    for marker, mime in _SERVED_MIME_BY_MARKER:
        if marker in markers:
            return mime
    return "application/octet-stream"


# Per-user budget for expensive avatar/icon image transforms. Each accepted
# upload re-decodes and resizes the image inside the manager and rewrites the
# stored row plus its Valkey caches; the global request limiter's per-user
# ceiling (10k/min) is far too high to bound that CPU/I/O amplification. Spend
# a dedicated, bounded counter before entering the image pipeline.
MAX_AVATAR_UPLOADS_PER_MINUTE = 10
AVATAR_UPLOAD_RATE_LIMIT_WINDOW_SECONDS = 60


def _check_avatar_upload_rate_limit(user_id: int, scope: str) -> None:
    """Charge a per-user bucket before an expensive avatar/image upload.

    Uses the shared rate-limit helper (which keeps a bounded in-memory counter
    when Valkey is unavailable) and fails closed if the limiter itself errors,
    so a store outage cannot silently reopen an unbounded upload corridor.
    """
    try:
        from src.core.database import check_rate_limit

        allowed, _remaining = check_rate_limit(
            f"avatars:{scope}:upload:{user_id}",
            MAX_AVATAR_UPLOADS_PER_MINUTE,
            AVATAR_UPLOAD_RATE_LIMIT_WINDOW_SECONDS,
        )
    except Exception as e:
        logger.error(f"Avatar upload rate limit unavailable: {e}")
        raise HTTPException(
            status_code=503,
            detail={
                "error": {
                    "code": 503,
                    "message": "Avatar uploads temporarily unavailable",
                }
            },
        ) from e
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": "Too many avatar uploads. Please slow down.",
                }
            },
        )


def _not_available() -> HTTPException:
    return HTTPException(
        status_code=500,
        detail={"error": {"code": 500, "message": "Avatars module not available"}},
    )


def _default_svg(seed: object, initials: str) -> tuple[str, str]:
    """Return ``(svg_markup, sha256_etag)`` for a default avatar.

    The template only depends on ``(seed, initials)``; the bounded cache keeps
    repeat requests from re-entering the manager and re-hashing the markup.
    """
    key = (str(seed), str(initials))
    cached = _default_svg_cache.get(key)
    if cached is not None:
        return cached
    from src.core.avatars import generate_default_svg

    svg_content = generate_default_svg(seed, initials)
    svg_bytes = svg_content.encode() if isinstance(svg_content, str) else svg_content
    etag = hashlib.sha256(svg_bytes).hexdigest()
    result = (svg_content, etag)
    _default_svg_cache.set(key, result)
    return result


def _not_modified(etag: str) -> Response:
    """Build a 304 that keeps the identity and policy of the 200 response.

    RFC 9110 requires a 304 to repeat the ETag and every cache control the 200
    would have carried. These surfaces serve user-controlled bytes that may
    embed credentials, so their 200 is ``Cache-Control: no-store``: a bare 304
    leaves any previously stored policy (and its freshness) untouched, so a
    cache could treat the private body as freshly validated and keep replaying
    it. The response hardening headers are repeated as well so a revalidation
    never downgrades what a stored copy already had.
    """
    return Response(
        status_code=304,
        headers={
            "Cache-Control": "no-store",
            "ETag": etag,
            "Cross-Origin-Resource-Policy": "cross-origin",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/users/{user_id}",
    summary="Get user avatar",
    responses={
        200: {
            "description": "The user avatar image file",
            "content": {
                "image/png": {},
                "image/jpeg": {},
                "image/gif": {},
                "image/webp": {},
                "image/svg+xml": {},
            },
        },
        400: {"model": ErrorResponse, "description": "Invalid user ID"},
        404: {"model": ErrorResponse, "description": "Avatar not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_user_avatar(user_id: SnowflakeIDParam, request: Request):
    """
    Get user avatar image.

    Returns the avatar image bytes with appropriate content type.
    """
    avatars = api.get_avatars()
    if not avatars:
        logger.error("Avatars module not available")
        raise _not_available()

    try:
        uid = user_id

        # 1. Fast check for ETag. A cached "no avatar" verdict skips both the
        # checksum and the binary lookup (each a DB round-trip on a miss).
        etag_client = request.headers.get("If-None-Match")
        avatar_absent = bool(_avatar_absent_cache.get(uid))

        checksum = None
        if not avatar_absent:
            # Check local RAM cache for checksum first
            checksum = _avatar_checksum_cache.get(uid)
            if not checksum:
                try:
                    checksum = avatars.get_user_avatar_checksum(uid)
                    if checksum:
                        _cache_set_checksum(_avatar_checksum_cache, uid, checksum)
                except Exception as cache_error:
                    # The avatar is still served; only the ETag cache misses.
                    logger.debug(f"avatar checksum cache store failed: {cache_error}")

            # Flexible ETag check (handles weak tags and quotes). Only an exact
            # match is accepted - a substring check previously let any client ETag
            # containing the checksum substring return 304.
            if checksum and etag_client:
                if (
                    etag_client == checksum
                    or etag_client == f'"{checksum}"'
                    or etag_client == f'W/"{checksum}"'
                ):
                    return _not_modified(f'"{checksum}"')

        # 2. Fetch full data (no threadpool - the module handles caching
        # internally). Resolved-payload cache first: an entry is only stored
        # after the serve-safety verdict below has passed, and uploads/
        # deletions invalidate it, so a warm hit skips the manager's binary
        # DB/Valkey lookup without changing the bytes served.
        try:
            result = None if avatar_absent else _user_payload_cache.get(uid)
            if result is None and not avatar_absent:
                result = avatars.get_user_avatar_data(uid)
                if result is not None:
                    # SECURITY: defense in depth - never serve a script-carrying
                    # SVG raw, even if a poisoned row bypasses the manager guard.
                    _payload, _ctype, _avatar_checksum = result
                    if is_serve_safe(_ctype, _payload, _avatar_checksum):
                        _user_payload_cache[uid] = result
                    else:
                        logger.warning(
                            "Blocked unsafe stored avatar serve for user "
                            f"{uid} (type={_ctype})"
                        )
                        result = None
            if not result:
                # Remember the negative lookup so repeat requests skip both
                # the checksum and the binary read for this user. Only a miss
                # may prime it: re-priming on a hit restarted the TTL every
                # request, so a hot user's "absent" verdict never expired and
                # a peer node's upload was never observed.
                if not avatar_absent:
                    _cache_set_checksum(_avatar_absent_cache, uid, "1")
                # Generate a default SVG avatar if none exists
                cached_initials = _user_initials_cache.get(uid)
                if cached_initials is not None:
                    cached_username, initials = cached_initials.split("|", 1)
                    username = cached_username or None
                else:
                    # Try to get username for initials (match frontend logic)
                    username = None
                    initials = "UC"
                    try:
                        auth_mod = api.get_auth()
                        if auth_mod:
                            profiles = auth_mod.get_user_profiles_bulk([uid])
                            user = profiles.get(str(uid)) if profiles else None
                            if user:
                                username = getattr(user, "get", None)
                                username = (
                                    user.get("username", "User")
                                    if callable(username)
                                    else getattr(user, "username", "User")
                                ).strip()
                                if username:
                                    initials = username[: min(2, len(username))].upper()
                    except Exception as initial_error:
                        logger.debug(
                            f"avatar initials fallback failed: {initial_error}"
                        )
                    _cache_set_checksum(
                        _user_initials_cache, uid, f"{username or ''}|{initials}"
                    )

                svg_content, svg_etag = _default_svg(username or str(uid), initials)

                if etag_client == f'"{svg_etag}"':
                    return _not_modified(f'"{svg_etag}"')

                return Response(
                    content=svg_content,
                    media_type="image/svg+xml",
                    headers={
                        # Fail closed: avatar bytes are user-controlled and may
                        # carry credential material (recovery codes, one-time
                        # links, invite codes embedded in the image). Never let
                        # a shared cache store them, and never grant wildcard
                        # cross-origin reads. The response-policy middleware
                        # applies the configured CORS allowlist instead.
                        "Cache-Control": "no-store",  # user bytes may embed credentials
                        "ETag": f'"{svg_etag}"',
                        "Cross-Origin-Resource-Policy": "cross-origin",
                        "X-Content-Type-Options": "nosniff",
                        "Content-Disposition": content_disposition(
                            "avatar.svg", disposition="inline"
                        ),
                    },
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to fetch avatar for user {user_id}: {e}", exc_info=True
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Failed to fetch avatar"}},
            )

        avatar_data, _declared_content_type, checksum = result

        # Update local checksum cache. Only a value that is not already cached
        # may be stored: this cache is process-local, so its TTL is the whole
        # cross-node staleness window for the ETag fast path. Re-storing an
        # identical warm entry (this request may have been a hit on the
        # resolved-payload cache) restarted that TTL on every serve, so a hot
        # avatar's pre-upload ETag could outlive the payload entry it came from.
        if checksum and _avatar_checksum_cache.get(uid) != checksum:
            _cache_set_checksum(_avatar_checksum_cache, uid, checksum)

        # Never echo the stored (client-supplied) type as the response MIME;
        # derive it from the validated bytes actually being served.
        served_content_type = _served_content_type(avatar_data)

        return Response(
            content=avatar_data,
            media_type=served_content_type,
            headers={
                # Fail closed: see the default-avatar branch above. User-uploaded
                # image bytes must never be shared-cached or CORS-wildcarded.
                "Cache-Control": "no-store",  # user bytes may embed credentials
                "ETag": f'"{checksum}"',
                "Content-Length": str(len(avatar_data)),
                "Cross-Origin-Resource-Policy": "cross-origin",
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": content_disposition(
                    f"avatar.{extension_for_content_type(served_content_type)}",
                    disposition="inline",
                ),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in get_user_avatar for user {user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/users/@me",
    response_model=AvatarUploadResponse,
    summary="Upload my avatar",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid file type or read error"},
        401: {"model": ErrorResponse, "description": "Invalid user token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def upload_my_avatar(
    file: UploadFile = File(...), current_user: TokenInfo = Depends(get_current_user)
) -> AvatarUploadResponse:
    """
    Upload current user's avatar.

    Accepts image file upload and stores it in the database.
    """
    require_user_token(current_user)
    avatars = api.get_avatars()
    if not avatars:
        logger.error("Avatars module not available")
        raise _not_available()

    # Validate file type (quick reject before reading the body).
    if not file.content_type or not file.content_type.startswith("image/"):
        logger.warning(
            f"User {current_user.user_id} attempted to upload non-image file: {file.content_type}"
        )
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "File must be an image"}},
        )

    # Read file data
    try:
        file_data = await read_upload_capped(file, MAX_AVATAR_UPLOAD)
    except Exception as e:
        logger.error(
            f"Failed to read avatar file upload from user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=400,
            # Fail closed: the raw exception detail (which can embed an
            # absolute filesystem path) was logged above with exc_info and
            # must never be echoed to the client (CWE-209).
            detail={"error": {"code": 400, "message": "Failed to read file"}},
        )

    # Hardened validation: allowed MIME, magic-byte/content-type verification,
    # size limit. Fail closed; never leak exception text.
    try:
        validate_avatar_upload(file.content_type, file_data)
    except AvatarValidationError:
        logger.warning(
            f"User {current_user.user_id} uploaded a rejected avatar file "
            f"(type={file.content_type}, size={len(file_data)})"
        )
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "File must be an image"}},
        )

    # Bound repeated expensive uploads before the manager decodes/resizes.
    # Cheap rejections above (bad type, oversized body, failed validation)
    # leave the budget untouched.
    _check_avatar_upload_rate_limit(current_user.user_id, "user")

    try:
        try:
            result = avatars.upload_user_avatar(
                user_id=current_user.user_id,
                image_data=file_data,
                content_type=file.content_type,
            )
        except (ValueError, TypeError):
            # M1: invalid image data is a CLIENT error - report it as such
            # instead of a misleading "Internal server error" 400.
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid image file"}},
            )
        except Exception as e:
            logger.error(
                f"Failed to upload avatar for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Upload failed"}},
            )

        # Invalidate user cache
        try:
            invalidate_user_rows(current_user.user_id)
        except Exception as e:
            logger.debug(
                f"Failed to invalidate cache for user {current_user.user_id} after avatar upload: {e}"
            )
        _invalidate_user_avatar_cache(current_user.user_id)

        # H2 parity: the composer path (POST /users/@me/avatar) emits
        # USER_UPDATE so open sessions refresh; this sibling endpoint must
        # behave identically instead of leaving stale avatars everywhere.
        try:
            from src.core.events.gateway_emit import emit_user_update

            emit_user_update(
                {
                    "id": str(current_user.user_id),
                    "username": "",
                    "avatar_url": result["url"],
                },
                exclude_user_id=current_user.user_id,
            )
        except Exception as ge:
            logger.debug(f"emit_user_update (avatar upload) failed: {ge}")

        upload_result = upload_result_from_manager(result)
        return AvatarUploadResponse(
            success=upload_result.success,
            avatar_url=upload_result.url,
            width=upload_result.width,
            height=upload_result.height,
            size=upload_result.size,
            animated=upload_result.animated,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in upload_my_avatar for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/users/@me",
    response_model=SuccessResponse,
    summary="Delete my avatar",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid user token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def delete_my_avatar(
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Delete current user's avatar.
    """
    require_user_token(current_user)
    avatars = api.get_avatars()
    if not avatars:
        logger.error("Avatars module not available")
        raise _not_available()

    try:
        try:
            deleted = avatars.delete_user_avatar(current_user.user_id)
        except Exception as e:
            logger.error(
                f"Failed to delete avatar for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Failed to delete avatar"}},
            )

        # Invalidate user cache
        try:
            invalidate_user_rows(current_user.user_id)
        except Exception as e:
            logger.debug(
                f"Failed to invalidate cache for user {current_user.user_id} after avatar deletion: {e}"
            )
        _invalidate_user_avatar_cache(current_user.user_id)

        # H2 parity: connected sessions must learn the avatar was removed.
        try:
            from src.core.events.gateway_emit import emit_user_update

            emit_user_update(
                {
                    "id": str(current_user.user_id),
                    "username": "",
                    "avatar_url": "",
                },
                exclude_user_id=current_user.user_id,
            )
        except Exception as ge:
            logger.debug(f"emit_user_update (avatar delete) failed: {ge}")

        return SuccessResponse(success=deleted, message=None)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in delete_my_avatar for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


# NOTE (M5): _icon_checksum_cache is defined once at module top as a
# _BoundedChecksumCache; no second definition here (it would rebind to an
# unbounded plain dict and wipe the cache).


@router.get(
    "/servers/{server_id}",
    summary="Get server icon",
    responses={
        200: {
            "description": "The server icon image file",
            "content": {
                "image/png": {},
                "image/jpeg": {},
                "image/gif": {},
                "image/webp": {},
                "image/svg+xml": {},
            },
        },
        400: {"model": ErrorResponse, "description": "Invalid server ID"},
        404: {"model": ErrorResponse, "description": "Icon not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_server_icon(server_id: SnowflakeIDParam, request: Request):
    """
    Get server icon image.

    Returns the icon image bytes with appropriate content type.
    """
    avatars = api.get_avatars()
    if not avatars:
        logger.error("Avatars module not available")
        raise _not_available()

    try:
        sid = server_id

        # 1. Fast check for ETag. A cached "no icon" verdict skips both the
        # checksum and the binary lookup (each a DB round-trip on a miss).
        etag_client = request.headers.get("If-None-Match")
        icon_absent = bool(_icon_absent_cache.get(sid))

        checksum = None
        if not icon_absent:
            # Check local RAM cache for checksum first
            checksum = _icon_checksum_cache.get(sid)
            if not checksum:
                try:
                    checksum = avatars.get_server_icon_checksum(sid)
                    if checksum:
                        _cache_set_checksum(_icon_checksum_cache, sid, checksum)
                except Exception as cache_error:
                    logger.debug(
                        f"server icon checksum cache store failed: {cache_error}"
                    )

            if checksum and etag_client == f'"{checksum}"':
                return _not_modified(f'"{checksum}"')

        # 2. Fetch full data (resolved-payload cache first). An entry is only
        # stored after the serve-safety verdict below has passed, and uploads/
        # deletions invalidate it, so a warm hit skips the manager's checksum
        # and binary DB/Valkey lookups without changing the bytes served.
        try:
            result = None if icon_absent else _icon_payload_cache.get(sid)
            if result is None and not icon_absent:
                result = avatars.get_server_icon_data(sid)
                if result is not None:
                    # SECURITY: defense in depth - never serve a script-carrying
                    # SVG raw. Only validated payloads enter the resolved cache.
                    _payload, _ctype, _avatar_checksum = result
                    if is_serve_safe(_ctype, _payload, _avatar_checksum):
                        _icon_payload_cache[sid] = result
                    else:
                        logger.warning(
                            f"Blocked unsafe stored server icon serve {sid} (type={_ctype})"
                        )
                        result = None
            if not result:
                # Remember the negative lookup so repeat requests skip both
                # the checksum and the binary read for this server. Only a
                # miss may prime it: re-priming on a hit restarted the TTL on
                # every request, so a hot server's "absent" verdict never
                # expired and a peer node's upload was never observed.
                if not icon_absent:
                    _cache_set_checksum(_icon_absent_cache, sid, "1")
                # Generate a default SVG icon if none exists
                initials = _server_initials_cache.get(sid)
                if initials is None:
                    # Try to get server name for initials
                    initials = "S"
                    try:
                        db = api.get_db()
                        if db:
                            row = db.fetch_one(
                                "SELECT name FROM srv_servers WHERE id = ?", (sid,)
                            )
                            if row and row.get("name"):
                                name = str(row["name"]).strip()
                                if name:
                                    # First characters of the first two words,
                                    # or just the first two characters.
                                    words = name.split()
                                    if len(words) >= 2:
                                        initials = (words[0][0] + words[1][0]).upper()
                                    else:
                                        initials = name[: min(2, len(name))].upper()
                    except Exception as e:
                        logger.debug(f"Failed to get server name for initials: {e}")
                    _cache_set_checksum(_server_initials_cache, sid, initials)

                try:
                    svg_content, svg_etag = _default_svg(sid, initials)

                    if etag_client == f'"{svg_etag}"':
                        return _not_modified(f'"{svg_etag}"')

                    return Response(
                        content=svg_content,
                        media_type="image/svg+xml",
                        headers={
                            # Fail closed: icon bytes are user-controlled and may
                            # carry credential material. No shared cache, no
                            # wildcard CORS; the response-policy middleware owns
                            # the configured CORS allowlist.
                            "Cache-Control": "no-store",  # user bytes may embed credentials
                            "ETag": f'"{svg_etag}"',
                            "Cross-Origin-Resource-Policy": "cross-origin",
                            "X-Content-Type-Options": "nosniff",
                            "Content-Disposition": content_disposition(
                                "icon.svg", disposition="inline"
                            ),
                        },
                    )
                except Exception as e:
                    logger.error(
                        f"Failed to generate default SVG for server {sid}: {e}"
                    )
                    raise HTTPException(status_code=404, detail="Icon not found")
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to fetch icon for server {server_id}: {e}", exc_info=True
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Failed to fetch icon"}},
            )

        icon_data, _declared_content_type, checksum = result

        # Update local checksum cache. See get_user_avatar: re-storing an
        # identical warm entry would restart the TTL that bounds cross-node
        # ETag staleness, because a warm payload hit reaches this line too.
        if checksum and _icon_checksum_cache.get(sid) != checksum:
            _cache_set_checksum(_icon_checksum_cache, sid, checksum)

        # Derive the response MIME from the validated payload, never from the
        # stored (client-supplied) content-type column.
        served_content_type = _served_content_type(icon_data)

        return Response(
            content=icon_data,
            media_type=served_content_type,
            headers={
                # Fail closed: see the default-icon branch above. Server icons
                # must never be shared-cached or CORS-wildcarded.
                "Cache-Control": "no-store",  # user bytes may embed credentials
                "ETag": f'"{checksum}"',
                "Content-Length": str(len(icon_data)),
                "Cross-Origin-Resource-Policy": "cross-origin",
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": content_disposition(
                    f"icon.{extension_for_content_type(served_content_type)}",
                    disposition="inline",
                ),
            },
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in get_server_icon for server {server_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/servers/{server_id}",
    response_model=IconUploadResponse,
    summary="Upload server icon",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid file type or read error"},
        401: {"model": ErrorResponse, "description": "Invalid user token"},
        403: {"model": ErrorResponse, "description": "Permission denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def upload_server_icon(
    server_id: str,
    file: UploadFile = File(...),
    current_user: TokenInfo = Depends(get_current_user),
) -> IconUploadResponse:
    """
    Upload server icon.

    Requires server ownership or MANAGE_SERVER permission.
    """
    # The upload budget is keyed by ``current_user.user_id``; a bot token
    # carries its owner's id, so reject it before spending the owner's budget.
    require_user_token(current_user)
    avatars = api.get_avatars()
    servers = api.get_servers()
    sid: Optional[int] = None

    if not avatars:
        logger.error("Avatars module not available")
        raise _not_available()

    if not servers:
        logger.error("Servers module not available")
        raise _not_available()

    try:
        try:
            sid = parse_server_id(server_id)
        except AvatarValidationError:
            logger.warning(
                f"User {current_user.user_id} provided invalid server ID for icon upload: {server_id}"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        # Check permission
        try:
            server = servers.get_server(sid, current_user.user_id)
            if not server:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Server not found"}},
                )

            # Check if user is owner or has permission
            # A malformed-but-coercible owner row (e.g. 7.0 or True) must not
            # attest ownership for a non-owner; require a genuine int id.
            owner_id = server.owner_id
            is_owner = type(owner_id) is int and owner_id == current_user.user_id
            has_permission = False

            if not is_owner:
                member = servers.get_member(sid, current_user.user_id)
                if member:
                    # Check for server.manage permission
                    has_permission = servers.has_permission(
                        current_user.user_id, sid, "server.manage"
                    )

            if not is_owner and not has_permission:
                logger.warning(
                    f"User {current_user.user_id} denied MANAGE_SERVER for server {sid}"
                )
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Permission denied"}},
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Error checking permissions for server {sid} icon upload: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Failed to verify permissions"}
                },
            )

        # Validate file type
        if not file.content_type or not file.content_type.startswith("image/"):
            logger.warning(
                f"User {current_user.user_id} attempted to upload non-image icon for server {sid}: {file.content_type}"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "File must be an image"}},
            )

        # Read file data
        try:
            file_data = await read_upload_capped(file, MAX_AVATAR_UPLOAD)
        except Exception as e:
            logger.error(
                f"Failed to read icon file upload for server {sid} from user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=400,
                # Fail closed: the raw exception detail (which can embed an
                # absolute filesystem path) was logged above with exc_info and
                # must never be echoed to the client (CWE-209).
                detail={"error": {"code": 400, "message": "Failed to read file"}},
            )

        # Hardened validation: allowed MIME, magic-byte/content-type verification,
        # size limit. Fail closed; never leak exception text.
        try:
            validate_avatar_upload(file.content_type, file_data)
        except AvatarValidationError:
            logger.warning(
                f"User {current_user.user_id} uploaded a rejected icon for server {sid} "
                f"(type={file.content_type}, size={len(file_data)})"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "File must be an image"}},
            )

        # Same bounded budget for server icons (separate key so alternating
        # between the two endpoints cannot double the allowance).
        _check_avatar_upload_rate_limit(current_user.user_id, "server")

        try:
            result = avatars.upload_server_icon(
                server_id=sid, image_data=file_data, content_type=file.content_type
            )
        except (ValueError, TypeError):
            # M1: invalid image data is a CLIENT error - report it as such
            # instead of a misleading "Internal server error" 400.
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid image file"}},
            )
        except Exception as e:
            logger.error(f"Failed to upload icon for server {sid}: {e}", exc_info=True)
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Upload failed"}},
            )

        # H2: propagate the new icon to connected clients immediately so
        # every open session reflects the change (no stale icons until
        # re-fetch). The sibling /servers/{id}/icon endpoint emits too.
        try:
            from src.core.events.gateway_emit import emit_guild_update

            emit_guild_update(sid, icon=result["url"])
        except Exception as ge:
            logger.debug(f"emit_guild_update (icon upload) failed: {ge}")

        upload_result = upload_result_from_manager(result)
        return IconUploadResponse(
            success=upload_result.success,
            icon_url=upload_result.url,
            width=upload_result.width,
            height=upload_result.height,
            size=upload_result.size,
            animated=upload_result.animated,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in upload_server_icon for server {server_id} by user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
    finally:
        # Always drop cached icon state so a re-upload is reflected.
        if sid is not None:
            _invalidate_server_icon_cache(sid)


@router.delete(
    "/servers/{server_id}",
    response_model=SuccessResponse,
    summary="Delete server icon",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid user token"},
        403: {"model": ErrorResponse, "description": "Permission denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def delete_server_icon(
    server_id: str, current_user: TokenInfo = Depends(get_current_user)
) -> SuccessResponse:
    """
    Delete server icon.

    Requires server ownership or MANAGE_SERVER permission.
    """
    # The permission gate below runs as ``current_user.user_id``, which for a
    # bot token is its human owner. Without this rejection a narrow-scope bot
    # credential could wield the owner's server authority to delete the icon,
    # exactly as it could for the guarded upload sibling. No server icon
    # mutation is bot-authorized.
    require_user_token(current_user)
    avatars = api.get_avatars()
    servers = api.get_servers()

    if not avatars:
        logger.error("Avatars module not available")
        raise _not_available()

    if not servers:
        logger.error("Servers module not available")
        raise _not_available()

    try:
        try:
            sid = parse_server_id(server_id)
        except AvatarValidationError:
            logger.warning(f"Invalid server ID format for icon deletion: {server_id}")
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        # Check permission
        try:
            server = servers.get_server(sid, current_user.user_id)
            if not server:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Server not found"}},
                )

            # A malformed-but-coercible owner row (e.g. 7.0 or True) must not
            # attest ownership for a non-owner; require a genuine int id.
            owner_id = server.owner_id
            is_owner = type(owner_id) is int and owner_id == current_user.user_id
            has_permission = False

            if not is_owner:
                member = servers.get_member(sid, current_user.user_id)
                if member:
                    has_permission = servers.has_permission(
                        current_user.user_id, sid, "server.manage"
                    )

            if not is_owner and not has_permission:
                logger.warning(
                    f"User {current_user.user_id} denied MANAGE_SERVER for server {sid} icon deletion"
                )
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Permission denied"}},
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Error checking permissions for server {sid} icon deletion: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Failed to verify permissions"}
                },
            )

        try:
            deleted = avatars.delete_server_icon(sid)
        except Exception as e:
            # The detail (which can carry an absolute filesystem path from an
            # OSError) stays in the server log above; clients get the same
            # generic 500 message as the sibling handlers in this function.
            logger.error(f"Failed to delete icon for server {sid}: {e}", exc_info=True)
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

        # Invalidate only this server's cached rows. The old
        # ``invalidate_pattern(f"server:*{sid}*")`` used the id as a substring:
        # deleting the icon for server 7 also evicted rows for 17, 70, 700, ...
        # on every worker in a scaled fleet. Delegate to the anchored helper:
        # it refuses glob metacharacters and clears the real ``server:{sid}``
        # and ``servers:{sid}`` row keys.
        try:
            from src.core.database import invalidate_server

            invalidate_server(sid)
        except Exception as e:
            logger.debug(
                f"Failed to invalidate cache for server {sid} after icon deletion: {e}"
            )
        _invalidate_server_icon_cache(sid)

        # H2: icon removal must also reach connected clients immediately,
        # otherwise sessions keep showing the deleted icon until re-fetch.
        try:
            from src.core.events.gateway_emit import emit_guild_update

            emit_guild_update(sid, icon="")
        except Exception as ge:
            logger.debug(f"emit_guild_update (icon delete) failed: {ge}")

        return SuccessResponse(success=deleted, message=None)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in delete_server_icon for server {server_id} by user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


__all__ = [
    "router",
    "get_user_avatar",
    "upload_my_avatar",
    "delete_my_avatar",
    "get_server_icon",
    "upload_server_icon",
    "delete_server_icon",
    "_not_available",
]
