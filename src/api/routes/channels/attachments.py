from src.core.avatars.manager.upload_guard import sanitize_upload_filename
from src.core.security.hardening import parse_id
from fastapi import HTTPException, UploadFile, Depends
from starlette.concurrency import run_in_threadpool

import math

import src.api as api
from src.api.routes.channels.helpers import _get_upload_limit
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.channels import AttachmentUploadResponse
from src.api.schemas.common import ErrorResponse
from src.core.media.exceptions import (
    FileSizeError,
    FileTypeError,
    FileUploadError,
    MalwareDetectedError,
    MediaRateLimitError,
    ScannerUnavailableError,
    StorageQuotaExceededError,
)

import utils.logger as logger

from .base import ChannelBase


def _require_attachment_send_access(servers, user_id: int, addressed_id: int) -> None:
    """Fail closed when the attachment target is a server channel the caller
    cannot post to.

    The attachment route also accepts a server channel's linked
    ``conversation_id`` as a URL alias (the ``messaging.get_conversation``
    fallback). Participation is seeded for every server member on join and is
    NOT a send grant, so a member denied ``channels.view`` or ``messages.send``
    on a channel could otherwise upload an attachment "to" it by putting the
    linked conversation id in the URL. Reverse-resolve the alias
    membership-agnostically and require a live view + send grant on the real
    backing channel. A conversation with no backing channel is a genuine
    DM/group, already covered by the participation gate. Any unresolved
    permission data denies.
    """
    if not servers:
        # The backing-channel lookup cannot be evaluated without the servers
        # module. A private-channel alias can exist in the DB independently of
        # that module, so skipping this gate would let any participant upload
        # an attachment into a channel whose messages.send / timeout / view
        # grants were never checked. Deny instead; a wired store whose reverse
        # lookup finds no backing channel still allows genuine DMs below.
        raise PermissionError("Cannot verify channel send access")
    lookup = getattr(servers, "get_channel_by_conversation", None)
    if not callable(lookup):
        raise PermissionError("Cannot verify channel send access")
    try:
        info = lookup(addressed_id)
    except Exception:
        raise PermissionError("Cannot verify channel send access")
    if info is None:
        return  # DM/group conversation: participation already gated it
    channel_id = info.get("id") if isinstance(info, dict) else None
    server_id = info.get("server_id") if isinstance(info, dict) else None
    if channel_id is None or server_id is None:
        raise PermissionError("Cannot verify channel send access")

    timed_out = getattr(servers, "is_timed_out", None)
    has_permission = getattr(servers, "has_permission", None)
    if not (callable(timed_out) and callable(has_permission)):
        raise PermissionError("Cannot verify channel send access")
    # Reuse the srv_channels row the reverse lookup already loaded. The
    # row-accepting gate makes the same live membership + channels.view
    # decision as get_channel(channel_id, user_id) without a second
    # ``SELECT * FROM srv_channels`` of the identical row. Stub servers
    # modules that predate the row gate keep the authoritative get_channel
    # path, so no access is loosened.
    visible = None
    row_gate = getattr(servers, "channel_row_visible", None)
    if callable(row_gate):
        try:
            visible = bool(row_gate(info, user_id))
        except Exception:
            visible = None
    if visible is None:
        get_channel = getattr(servers, "get_channel", None)
        if not callable(get_channel):
            raise PermissionError("Cannot verify channel send access")
        try:
            visible = get_channel(int(channel_id), user_id) is not None
        except PermissionError:
            raise
        except Exception:
            raise PermissionError("Cannot verify channel send access")
    if not visible:
        raise PermissionError("Cannot post to this channel")
    try:
        if timed_out(user_id, int(server_id)):
            raise PermissionError("Timed out in this server")
        allowed = bool(
            has_permission(user_id, int(server_id), "messages.send", int(channel_id))
        )
    except PermissionError:
        raise
    except Exception:
        raise PermissionError("Cannot verify channel send access")
    if not allowed:
        raise PermissionError("Missing messages.send permission")


class ChannelAttachmentsMixin(ChannelBase):
    def _register_routes(self) -> None:
        self.router.add_api_route(
            "/{channel_id}/attachments",
            self._upload_attachment,
            methods=["POST"],
            response_model=AttachmentUploadResponse,
            summary="Upload attachment",
            responses={
                400: {
                    "model": ErrorResponse,
                    "description": "Invalid channel ID or file too large/unsupported",
                },
                401: {"model": ErrorResponse, "description": "Not authenticated"},
                403: {
                    "model": ErrorResponse,
                    "description": "No send/upload permission in channel",
                },
                404: {"model": ErrorResponse, "description": "Channel not found"},
                413: {
                    "model": ErrorResponse,
                    "description": "File exceeds the account tier upload limit",
                },
                500: {"model": ErrorResponse, "description": "Internal server error"},
            },
        )

    async def _upload_attachment(
        self,
        channel_id: str,
        file: UploadFile,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> AttachmentUploadResponse:
        servers_mod = api.get_servers()
        messaging = api.get_messaging()
        media = api.get_media()

        if not servers_mod:
            logger.error("Servers module not available for attachment upload")
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Servers module not available"}
                },
            )

        if not media:
            logger.error("Media module not available for attachment upload")
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Media module not available"}
                },
            )

        try:
            try:
                cid = parse_id(channel_id, "channel_id")
            except (ValueError, TypeError):
                logger.warning(
                    f"Invalid channel ID format for attachment: {channel_id}"
                )
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid channel ID"}},
                )

            # SECURITY (tier-cap parity): the client pre-checks the tier cap
            # at file selection, but a crafted client can skip that. Enforce
            # the same per-user limit server-side BEFORE probing channel
            # access or spooling the body, so low-tier accounts cannot
            # bypass their quota with raw HTTP.
            upload_limit = _get_upload_limit(current_user.user_id)
            if file.size is not None and file.size > upload_limit:
                raise HTTPException(
                    status_code=413,
                    detail={
                        "error": {
                            "code": 413,
                            "message": "File exceeds the maximum upload size for your account",
                        }
                    },
                )

            has_access = False
            channel = None

            if servers_mod:
                try:
                    channel = servers_mod.get_channel(cid, current_user.user_id)
                    if channel:
                        has_access = True
                except Exception as channel_error:
                    logger.debug(
                        f"attachment channel access check failed: {channel_error}"
                    )

            if not has_access and messaging:
                try:
                    conv = messaging.get_conversation(cid, current_user.user_id)
                    if conv:
                        has_access = True
                except Exception as conv_error:
                    logger.debug(
                        f"attachment conversation access check failed: {conv_error}"
                    )

            if not has_access:
                # Dual probe: 404 only when the channel genuinely does not
                # exist; 403 when it exists but the caller is blocked.
                exists = False
                if servers_mod and channel is None:
                    try:
                        exists = bool(servers_mod.channel_exists(cid))
                    except Exception:
                        exists = False
                if not exists and messaging:
                    try:
                        exists = bool(messaging.conversation_exists(cid))
                    except Exception:
                        exists = False
                if not exists:
                    logger.warning(
                        f"User {current_user.user_id} uploaded attachment to "
                        f"nonexistent channel {cid}"
                    )
                    raise HTTPException(
                        status_code=404,
                        detail={"error": {"code": 404, "message": "Channel not found"}},
                    )
                logger.warning(
                    f"User {current_user.user_id} denied access to channel {cid} for attachment upload"
                )
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Channel access denied"}},
                )

            # The conversation probe above also accepts a server channel's
            # linked conversation_id as an address alias. When channel
            # resolution did not yield a server channel, reverse-resolve the
            # alias and require a live view + send grant on the real backing
            # channel; participation alone is not a send grant.
            if channel is None and servers_mod:
                try:
                    _require_attachment_send_access(
                        servers_mod, current_user.user_id, cid
                    )
                except PermissionError as perm_exc:
                    logger.warning(
                        f"User {current_user.user_id} denied attachment upload "
                        f"to {cid}: {perm_exc}"
                    )
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error": {
                                "code": 403,
                                "message": "You do not have permission to upload files in this channel",
                            }
                        },
                    )

            # Permission tier: membership alone is not enough - uploading
            # consumes storage quota, so require the send/upload permission.
            if channel is not None and getattr(channel, "server_id", None):
                try:
                    allowed = servers_mod.has_permission(
                        current_user.user_id,
                        channel.server_id,
                        "messages.send",
                        cid,
                    )
                except Exception as perm_exc:
                    logger.warning(
                        f"Permission check failed for attachment upload in "
                        f"channel {cid}: {perm_exc}"
                    )
                    allowed = False
                if not allowed:
                    logger.warning(
                        f"User {current_user.user_id} lacks messages.send "
                        f"permission in channel {cid} (attachment upload denied)"
                    )
                    raise HTTPException(
                        status_code=403,
                        detail={
                            "error": {
                                "code": 403,
                                "message": "You do not have permission to upload files in this channel",
                            }
                        },
                    )

            try:

                def _upload_with_cleanup():
                    import src.api as api_module

                    db = api_module.get_db()
                    try:
                        stream = file.file
                        stream.seek(0)
                        return media.upload_stream(
                            user_id=current_user.user_id,
                            stream=stream,
                            filename=sanitize_upload_filename(
                                file.filename, default="attachment"
                            ),
                            content_type=file.content_type
                            or "application/octet-stream",
                            size=file.size or 0,
                            # The declared size is untrusted; enforce the
                            # resolved tier cap against the bytes actually
                            # streamed so an omitted/understated size cannot
                            # bypass it.
                            tier_limit=upload_limit,
                        )
                    finally:
                        if db:
                            db.close()

                result = await run_in_threadpool(_upload_with_cleanup)

                thumbnails_str = (
                    {str(k): v for k, v in result.thumbnails.items()}
                    if result.thumbnails
                    else None
                )
                return AttachmentUploadResponse(
                    id=str(result.file_id),
                    filename=result.filename,
                    size=result.size,
                    content_type=result.content_type,
                    url=result.url,
                    hash=result.checksum,
                    thumbnails=thumbnails_str,
                )
            except HTTPException:
                raise
            except MediaRateLimitError as e:
                # An exhausted upload budget is a temporary denial, not a
                # server fault: answer 429 with the retry hint instead of
                # letting the generic handler turn it into a 500.
                retry_after = max(1, math.ceil(e.retry_after_seconds))
                logger.warning(
                    f"Attachment upload rate limited for user {current_user.user_id}: {e}"
                )
                raise HTTPException(
                    status_code=429,
                    detail={
                        "error": {
                            "code": 429,
                            "message": "Upload rate limit exceeded",
                        }
                    },
                    headers={"Retry-After": str(retry_after)},
                )
            except StorageQuotaExceededError as e:
                logger.warning(
                    f"Storage quota blocked attachment for user {current_user.user_id}: {e}"
                )
                raise HTTPException(
                    status_code=413,
                    detail={
                        "error": {
                            "code": 413,
                            "message": str(e),
                            "used_bytes": e.used_bytes,
                            "limit_bytes": e.limit_bytes,
                            "requested_bytes": e.requested_bytes,
                        }
                    },
                )
            except (FileSizeError, FileTypeError, FileUploadError) as e:
                logger.warning(
                    f"Attachment rejected for user {current_user.user_id} in "
                    f"channel {cid}: {e}"
                )
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid request"}},
                )
            except (MalwareDetectedError, ScannerUnavailableError) as e:
                logger.warning(
                    f"File upload blocked for user {current_user.user_id}: {e}"
                )
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "File rejected by security scan",
                        }
                    },
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Unexpected error in upload_attachment for {channel_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {
                        "code": 500,
                        "message": "Internal server error",
                    }
                },
            )
