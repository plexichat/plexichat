"""
Message export routes - Chat transcript export endpoints.
"""

from src.core.security.hardening import parse_id

from src.core.security.hardening import sanitize_header_filename

import time
import json

from fastapi import APIRouter, HTTPException, Depends
from starlette.responses import FileResponse

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.messages import (
    TranscriptExportRequest,
    TranscriptExportResponse,
    TranscriptExportStatusResponse,
)
from src.api.schemas.common import ErrorResponse
from src.api.routes.users.helpers import require_user_token
from .helpers import require_snowflake

router = APIRouter(tags=["Messages"])

# Export ids are server-generated (``export_`` + base64url entropy). The
# service validates their exact shape, but the route should still refuse an
# oversized/control-character token before handing it to path construction.
_EXPORT_ID_MAX_LEN = 128


def _validate_export_id(export_id: str) -> str:
    if (
        not isinstance(export_id, str)
        or not export_id
        or len(export_id) > _EXPORT_ID_MAX_LEN
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in export_id)
    ):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid export ID"}},
        )
    return export_id


# Core export failures embed raw ``str(e)`` in the result's ``error`` field.
# A DB/driver exception there can carry SQL fragments, table names, a DSN or
# a filesystem path (CWE-209). The detail stays in the server log; clients
# get a stable, non-sensitive value instead.
_CLIENT_EXPORT_ERROR = "Export failed"


def _safe_export_error(error: object) -> str | None:
    """Return a client-safe export error value, never raw exception text."""
    return _CLIENT_EXPORT_ERROR if error else None


def _export_not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={"error": {"code": 404, "message": "Channel not found"}},
    )


def _require_export_channel_view(servers_mod, cid, user_id) -> None:
    """Fail closed when ``cid`` is a server channel the caller cannot view.

    ``get_channel`` returns ``None`` both for "not a server channel" and for a
    channel denied by ``channels.view``. The direct-conversation fallback in
    ``request_transcript_export`` treats that ``None`` as a DM-style id and
    authorizes on bare participation -- which every server member has,
    independent of ``channels.view``. The URL id may also be the channel's
    linked *conversation* id, so gate both spellings membership-agnostically
    before any participation-only transcript read can happen.
    """
    if not servers_mod:
        # The backing-channel/alias lookup cannot be evaluated without the
        # servers module. A private-channel alias can exist in the DB
        # independently of that module, so skipping this gate would let a
        # member denied channels.view export a full private-channel transcript.
        # Deny instead; a wired store with no backing channel still allows a
        # genuine DM below.
        raise _export_not_found()
    get_channel = getattr(servers_mod, "get_channel", None)
    channel_exists = getattr(servers_mod, "channel_exists", None)
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)

    # 1) cid used directly as a channel id.
    if callable(get_channel):
        try:
            if get_channel(cid, user_id) is not None:
                return  # live view grant on the addressed channel
        except Exception:
            raise _export_not_found()
    if callable(channel_exists):
        try:
            if channel_exists(cid):
                raise _export_not_found()
        except HTTPException:
            raise
        except Exception:
            # Cannot prove it is NOT a server channel; keep checking the
            # reverse lookup rather than serving a possibly private export.
            pass

    # 2) cid used as the linked conversation id (server-channel alias).
    if callable(reverse):
        try:
            backing = reverse(cid)
        except Exception:
            raise _export_not_found()
        if backing is not None:
            channel_id = (
                backing.get("id")
                if isinstance(backing, dict)
                else getattr(backing, "id", None)
            )
            if channel_id is None:
                raise _export_not_found()
            try:
                channel_id = int(channel_id)
            except (TypeError, ValueError):
                raise _export_not_found()
            # Reuse the srv_channels row the reverse lookup already loaded. The
            # row-accepting gate makes the same live membership + channels.view
            # decision as get_channel(channel_id, user_id) without a second
            # ``SELECT * FROM srv_channels`` of the identical row. Stub servers
            # modules that predate the row gate keep the authoritative get_channel
            # path, so no access is loosened.
            visible = None
            row_gate = getattr(servers_mod, "channel_row_visible", None)
            if callable(row_gate):
                try:
                    visible = bool(row_gate(backing, user_id))
                except Exception:
                    visible = None
            if visible is None:
                if not callable(get_channel):
                    raise _export_not_found()
                try:
                    visible = get_channel(channel_id, user_id) is not None
                except HTTPException:
                    raise
                except Exception:
                    raise _export_not_found()
            if not visible:
                raise _export_not_found()
    # No server channel backs this id: a genuine DM/group conversation whose
    # access is gated by the participation check in the caller.


def _require_export_download_access(servers_mod, db, cid: int, user_id: int) -> None:
    """Re-check *live* channel/membership access when a stored export is downloaded.

    Request-time authorization is a point-in-time membership snapshot. A member
    kicked from the server, denied ``channels.view`` or removed from the
    conversation afterwards would otherwise keep downloading the transcript for
    the rest of its TTL on nothing but record ownership. Re-run the same live
    gates the request path uses: a directly viewable server channel is a live
    grant; otherwise require the conversation-id alias to have no private
    backing channel and require current conversation participation. Anything
    that cannot be proven denies.
    """
    if servers_mod:
        get_channel = getattr(servers_mod, "get_channel", None)
        if callable(get_channel):
            try:
                channel = get_channel(cid, user_id)
            except Exception:
                channel = None
            if channel is not None:
                return  # live view grant on the addressed channel
    _require_export_channel_view(servers_mod, cid, user_id)
    from src.core.messaging.repositories.participant import ParticipantRepository

    if db is None or not ParticipantRepository(db).exists(cid, user_id):
        raise _export_not_found()


@router.post(
    "/channels/{channel_id}/messages/export",
    response_model=TranscriptExportResponse,
    summary="Export chat transcript",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Export not allowed"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def request_transcript_export(
    channel_id: str,
    body: TranscriptExportRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> TranscriptExportResponse:
    """Request a chat transcript export for a channel."""
    # A bot token's ``user_id`` is its human owner, and this handler stores the
    # export under that id (and gates later reads/downloads on it). Transcript
    # export is an owner-scoped, human-only feature: reject bot credentials
    # before they can create an export in the owner's name.
    require_user_token(current_user)
    msg_manager = api.get_messaging()
    servers_mod = api.get_servers()

    if not msg_manager:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    try:
        cid = parse_id(channel_id, "channel_id")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        )

    conv_id = cid

    # SECURITY: authorization is enforced UNCONDITIONALLY. The previous
    # implementation ran all permission checks only when the servers
    # module resolved the channel; if get_channel returned falsy (or
    # servers_mod was None) every check was skipped and any authenticated
    # user could dump a conversation they were not part of.
    channel = None
    if servers_mod:
        try:
            channel = servers_mod.get_channel(cid, current_user.user_id)
        except HTTPException:
            raise
        except Exception:
            logger.warning(
                f"Transcript export: get_channel({cid}) failed for user "
                f"{current_user.user_id}; falling back to direct "
                f"conversation authorization"
            )
            channel = None

    if channel is not None:
        # DM/Group DM channels - export disabled
        channel_type = getattr(channel, "channel_type", None)
        channel_type_str = (
            channel_type.value
            if channel_type and hasattr(channel_type, "value")
            else str(channel_type)
        )
        if channel_type_str in ("dm", "group_dm"):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Transcript export is not available in direct messages",
                    }
                },
            )

        # Check channel-level export setting
        if not getattr(channel, "transcript_export_enabled", True):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Transcript export is disabled for this channel",
                    }
                },
            )

        # Check user permission (fail closed: no permissions means deny)
        if not servers_mod:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "You do not have permission to export transcripts",
                    }
                },
            )
        # ``messages.export_transcript`` and ``administrator`` are SERVER-scoped
        # permissions (the catalog places export under its own section, not
        # under ``Message permissions (per channel)``). Resolving them with the
        # channel id folded that channel's overrides into the result, so a
        # per-channel allow grant could authorize a full transcript export even
        # when the member had no server-level grant. Resolve at server scope.
        permissions = (
            servers_mod.get_permissions(current_user.user_id, channel.server_id) or {}
        )
        if not permissions.get("messages.export_transcript") and not permissions.get(
            "administrator"
        ):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "You do not have permission to export transcripts",
                    }
                },
            )

        if hasattr(channel, "conversation_id") and channel.conversation_id:
            conv_id = channel.conversation_id
    else:
        # Channel not resolvable through the servers module. ``get_channel``
        # returns ``None`` for a view-denied channel as well as for a genuine
        # DM, and the URL id may be the channel's linked conversation id, so
        # gate that alias membership-agnostically before the participation-only
        # authorization below (a server member is a participant regardless of
        # ``channels.view``).
        _require_export_channel_view(servers_mod, cid, current_user.user_id)
        # Now authorize directly against messaging data. DM/group conversations
        # are never exportable, and the requester MUST be a participant of the
        # target conversation.
        db = api.get_db()
        try:
            conv = (
                db.fetch_one(
                    "SELECT conversation_type, metadata FROM msg_conversations WHERE id = ?",
                    (cid,),
                )
                if db
                else None
            )
            if not conv:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Channel not found"}},
                )
            # Participation is checked BEFORE the conversation-type refusal:
            # for a non-participant, a real DM/group and an id that never
            # existed must be indistinguishable (404). Checking the type first
            # answered 403 "not available in direct messages" only for ids
            # that really are conversations, which is an existence oracle.
            from src.core.messaging.repositories.participant import (
                ParticipantRepository,
            )

            participants = ParticipantRepository(db)
            if not participants.exists(cid, current_user.user_id):
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Channel not found"}},
                )
            ctype = conv["conversation_type"] if isinstance(conv, dict) else conv[0]
            raw_metadata = conv.get("metadata") if isinstance(conv, dict) else conv[1]
            try:
                metadata = (
                    json.loads(raw_metadata)
                    if isinstance(raw_metadata, (str, bytes, bytearray))
                    else (raw_metadata or {})
                )
            except Exception:
                metadata = {}
            # A server channel's linked conversation is also GROUP-typed; it is
            # identified by its server_id metadata and was already gated for
            # channel view above. Genuine group DMs (and all DMs) are not
            # exportable, matching the 1:1 rule and the module's documented
            # intent. Unreadable metadata fails closed as a DM/group.
            is_server_conversation = isinstance(metadata, dict) and metadata.get(
                "server_id"
            )
            if ctype in ("dm", "group_dm") or (
                ctype == "group" and not is_server_conversation
            ):
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": {
                            "code": 403,
                            "message": "Transcript export is not available in direct messages",
                        }
                    },
                )
        finally:
            if db:
                db.close()

    # Check export is enabled
    import utils.config as config

    export_config = config.get("transcript_export", {})
    if not export_config.get("enabled", True):
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Transcript export is disabled"}},
        )

    # Check format is allowed
    allowed_formats = export_config.get(
        "allowed_formats", ["json", "csv", "txt", "html"]
    )
    if body.format not in allowed_formats:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": f"Format '{body.format}' not allowed. Allowed: {', '.join(allowed_formats)}",
                }
            },
        )

    try:
        from starlette.concurrency import run_in_threadpool

        def _request_export(uid, cid, fmt, frm, to, tz):
            from src.core.messaging.services.export import TranscriptExportService

            db = api.get_db()
            try:
                from src.core.messaging.repositories.message import MessageRepository
                from src.core.messaging.repositories.participant import (
                    ParticipantRepository,
                )

                svc = TranscriptExportService(
                    db, MessageRepository(db), ParticipantRepository(db)
                )
                return svc.request_export(uid, cid, fmt, frm, to, tz)
            finally:
                if db:
                    db.close()

        result = await run_in_threadpool(
            _request_export,
            current_user.user_id,
            conv_id,
            body.format,
            body.from_date,
            body.to_date,
            body.timezone,
        )

        return TranscriptExportResponse(
            export_id=result["export_id"],
            status=result["status"],
            message_count=result.get("message_count", 0),
            file_url=result.get("file_url"),
            expires_at=result.get("expires_at"),
            error=_safe_export_error(result.get("error")),
        )
    except PermissionError as e:
        # Service-level authorization (defense-in-depth behind the route's
        # own checks): non-participant exports are forbidden, not errors.
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": "You do not have permission to export transcripts",
                }
            },
        ) from e
    except Exception as e:
        logger.error(f"Export request failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/channels/{channel_id}/messages/export/{export_id}",
    response_model=TranscriptExportStatusResponse,
    summary="Get export status",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Export not found"},
    },
)
async def get_export_status(
    channel_id: str,
    export_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> TranscriptExportStatusResponse:
    """Get the status of a transcript export request."""
    # ``status["user_id"] == current_user.user_id`` below is the ownership
    # gate. For a bot credential ``user_id`` is the owner, so without this
    # guard a bot passes the gate and reads the owner's private export status.
    require_user_token(current_user)
    cid = require_snowflake(channel_id, "channel_id", "Invalid channel ID")
    export_id = _validate_export_id(export_id)
    try:
        db = api.get_db()
        try:
            from src.core.messaging.services.export import TranscriptExportService
            from src.core.messaging.repositories.message import MessageRepository
            from src.core.messaging.repositories.participant import (
                ParticipantRepository,
            )

            svc = TranscriptExportService(
                db, MessageRepository(db), ParticipantRepository(db)
            )
            status = svc.get_export_status(export_id)
            # Re-authorize against CURRENT membership/channel grants. Record
            # ownership is a point-in-time snapshot: a viewer denied view on
            # the backing channel must not keep reading the stored export
            # message metadata (count, file_url) for the rest of its TTL.
            # Same fail-closed gate the download route already applies.
            _require_export_download_access(
                api.get_servers(), db, cid, current_user.user_id
            )
        finally:
            if db:
                db.close()
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Export status check failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    if not status:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Export not found"}},
        )

    # Ownership check
    if str(status.get("user_id")) != str(current_user.user_id):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Export not found"}},
        )

    return TranscriptExportStatusResponse(
        export_id=status["export_id"],
        status=status["status"],
        message_count=status.get("message_count", 0),
        file_url=status.get("file_url"),
        expires_at=status.get("expires_at"),
        error=_safe_export_error(status.get("error")),
    )


@router.get(
    "/channels/{channel_id}/messages/export/{export_id}/download",
    summary="Download transcript export",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Export not found or expired"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def download_transcript_export(
    channel_id: str,
    export_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    """Download a completed transcript export."""
    # The file path is resolved with ``current_user.user_id`` and the same
    # value is used as the ownership gate. For a bot that is the owner, so a
    # bot credential could otherwise download the owner's private transcript.
    require_user_token(current_user)
    cid = require_snowflake(channel_id, "channel_id", "Invalid channel ID")
    export_id = _validate_export_id(export_id)
    try:
        db = api.get_db()
        try:
            from src.core.messaging.services.export import TranscriptExportService
            from src.core.messaging.repositories.message import MessageRepository
            from src.core.messaging.repositories.participant import (
                ParticipantRepository,
            )

            svc = TranscriptExportService(
                db, MessageRepository(db), ParticipantRepository(db)
            )
            file_path = svc.get_export_file_path(export_id, str(current_user.user_id))
            status = svc.get_export_status(export_id)
            # Re-authorize against CURRENT membership/channel grants. Request
            # time access is only a snapshot; a revoked member must not keep
            # downloading the stored transcript for the remainder of its TTL.
            _require_export_download_access(
                api.get_servers(), db, cid, current_user.user_id
            )
        finally:
            if db:
                db.close()
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Export download failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    if not file_path or not status:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Export not found"}},
        )

    # Ownership check
    if str(status.get("user_id")) != str(current_user.user_id):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Export not found"}},
        )

    if status.get("expires_at", 0) < time.time():
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Export has expired"}},
        )

    filename = sanitize_header_filename(
        f"transcript_{channel_id}.{status.get('format', 'json')}"
    )
    return FileResponse(
        file_path,
        media_type=status.get("mime_type", "application/octet-stream"),
        filename=filename,
        # A JSON/CSV transcript must never be re-interpreted as HTML by a
        # browser that ignores the declared media type.
        headers={"X-Content-Type-Options": "nosniff"},
    )
