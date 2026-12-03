"""Artifact conversion of an existing chat upload."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any, Dict, Optional

import utils.config as config
import utils.logger as logger
import src.api as api
from fastapi import APIRouter, Depends, HTTPException, Request, status

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.request_guards import MISSING_REQUEST
from src.api.routes.users.helpers import require_user_token
from src.api.routes.admin._audit import log_admin_mutation
from src.api.schemas.artifacts import ArtifactResponse, ConvertUploadRequest
from src.api.schemas.common import ErrorResponse
from src.core.artifacts.models import ArtifactType
from src.core.security.audit import safe_log_line
from src.core.security.hardening import HardeningViolation, bounded_int, parse_id

from ..validation import parse_snowflake_id
from ...artifacts_helpers import (
    _AuthCache,
    _artifact_response,
    _authorize_scope,
    _emit_artifact_message,
    _get_manager,
    _is_conversation_member,
    _require_artifact_capability,
    _require_server_permission,
    _validate_artifact_scope,
)

router = APIRouter(prefix="/artifacts", tags=["Artifacts"])


def _scope_id(value: Any, field: str) -> Optional[int]:
    """Bind a caller-supplied convert-upload scope id through the strict snowflake gate.

    A bare ``int()`` laundered ``True``->1, ``5.9``->5, ``"٤٢"``->42,
    ``"1_2"``->12 and out-of-range/negative tokens into a *different* id before
    ``_require_server_permission`` / ``_validate_artifact_scope`` used it for an
    authorization decision. The ConvertUploadRequest schema rejects those on
    the normal HTTP path, but a directly constructed body or internal caller
    bypasses it; ``parse_id`` keeps the ASCII-only, 1..2**63-1 rule here too.
    """
    if value is None:
        return None
    return parse_id(value, field)


def _audit_rejected_upload(reason: str) -> None:
    """Leave a bounded, secret-safe operator trail for a refused upload.

    Only a fixed reason code reaches the log. Attachment ids, titles,
    sizes, file names and exception text are caller-controlled or
    sensitive, so none of them is included here. A sink failure must not
    change the caller's response.
    """
    try:
        logger.warning(safe_log_line("artifact.upload.rejected", reason))
    except Exception:
        pass


@lru_cache(maxsize=16)
def _bounded_max_artifact_size_mb(raw: Any) -> int:
    """Validate the configured artifact size cap once per distinct value.

    ``max_artifact_size_mb`` is request-invariant: it is read from config, and
    ``bounded_int`` is a pure function of that raw value. Re-validating it on
    every convert-upload request is repeated work. The cache is keyed on the
    raw value rather than holding a single frozen constant, so a config reload
    or an in-place ``config.set`` that changes the value still produces a fresh
    parse on first use -- identical output, no staleness.
    """
    return bounded_int(
        raw,
        "max_artifact_size_mb",
        minimum=1,
        maximum=10240,
    )


@router.post(
    "/convert-upload",
    response_model=ArtifactResponse,
    summary="Convert an upload to an artifact",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid input"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Attachment or message not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def _convert_upload_impl(
    body: ConvertUploadRequest,
    current_user: TokenInfo = Depends(get_current_user),
    request: Request = MISSING_REQUEST,
) -> ArtifactResponse:
    """Convert an existing attachment into an artifact."""
    # A bot token's user_id is its human owner. Without this gate a narrow
    # bot credential wields the owner's server/conversation authority through
    # _authorize_scope and authors the converted row as the owner.
    try:
        require_user_token(current_user)
    except HTTPException:
        _audit_rejected_upload("user_token_required")
        raise
    try:
        # DEV: bind caller-supplied scope ids through the strict snowflake gate
        # (no int() laundering of bools/floats/unicode digits/out-of-range ids).
        try:
            conversation_id = _scope_id(body.conversation_id, "conversation_id")
            channel_id = _scope_id(body.channel_id, "channel_id")
            server_id = _scope_id(body.server_id, "server_id")
        except (HardeningViolation, TypeError, ValueError) as exc:
            _audit_rejected_upload("invalid_scope")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"error": {"code": 400, "message": "Invalid artifact scope id"}},
            ) from exc

        db = api.get_db()
        if db is None:
            _audit_rejected_upload("database_unavailable")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={"error": {"code": 500, "message": "Database unavailable"}},
            )

        attachment_id = parse_snowflake_id(body.attachment_id, "attachment ID")
        if attachment_id is None:
            _audit_rejected_upload("invalid_attachment_id")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"error": {"code": 400, "message": "Invalid attachment ID"}},
            )
        row = db.fetch_one(
            "SELECT * FROM msg_attachments WHERE id = ? AND deleted = 0",
            (attachment_id,),
        )
        if not row:
            _audit_rejected_upload("attachment_not_found")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": {"code": 404, "message": "Attachment not found"}},
            )

        attachment = dict(row)
        attachment["attachment_id"] = attachment_id

        max_size_mb = _bounded_max_artifact_size_mb(
            config.get("artifacts", {}).get("max_artifact_size_mb", 200)
        )
        max_size_bytes = max_size_mb * 1024 * 1024
        attachment_size = bounded_int(
            attachment.get("size", 0) or 0,
            "attachment size",
            minimum=0,
            maximum=2**63 - 1,
        )
        if attachment_size > max_size_bytes:
            _audit_rejected_upload("quota_exceeded")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": {
                        "code": 400,
                        "message": f"Attachment exceeds maximum size of {max_size_mb} MB",
                    }
                },
            )

        # ``msg_attachments.size`` is copied verbatim from the client's
        # message attachment request (``AttachmentRequest.size``), so it is
        # only a hint. A caller can attach a large server-side media object
        # yet declare a one-byte size, slipping past the cap above. Resolve
        # the authoritative byte count from the media row that the attachment
        # repository canonicalized into ``metadata["file_id"]`` (it only
        # writes that id after verifying the media row exists) and enforce
        # the same cap against the larger of the two values.
        attachment_metadata = attachment.get("metadata")
        if isinstance(attachment_metadata, str):
            try:
                attachment_metadata = json.loads(attachment_metadata)
            except (TypeError, ValueError):
                attachment_metadata = None
        media_file_id = None
        if isinstance(attachment_metadata, dict):
            media_file_id = attachment_metadata.get(
                "file_id", attachment_metadata.get("media_file_id")
            )
        if media_file_id is not None:
            try:
                media_file_id = bounded_int(
                    media_file_id,
                    "attachment media file id",
                    minimum=1,
                    maximum=2**63 - 1,
                )
            except ValueError as exc:
                _audit_rejected_upload("invalid_media_reference")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Invalid attachment media reference",
                        }
                    },
                ) from exc
            media_row = db.fetch_one(
                "SELECT size FROM media_files WHERE id = ? AND deleted = 0",
                (media_file_id,),
            )
            if media_row and media_row.get("size") is not None:
                try:
                    authoritative_size = bounded_int(
                        media_row["size"],
                        "media file size",
                        minimum=0,
                        maximum=2**63 - 1,
                    )
                except ValueError as exc:
                    _audit_rejected_upload("invalid_media_size")
                    raise HTTPException(
                        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                        detail={
                            "error": {
                                "code": 500,
                                "message": "Media size is invalid",
                            }
                        },
                    ) from exc
                if authoritative_size > attachment_size:
                    attachment_size = authoritative_size
                if attachment_size > max_size_bytes:
                    _audit_rejected_upload("quota_exceeded")
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail={
                            "error": {
                                "code": 400,
                                "message": (
                                    f"Attachment exceeds maximum size of "
                                    f"{max_size_mb} MB"
                                ),
                            }
                        },
                    )

        msg_row = db.fetch_one(
            "SELECT conversation_id, author_id FROM msg_messages WHERE id = ? AND deleted = 0",
            (attachment["message_id"],),
        )
        if not msg_row:
            _audit_rejected_upload("source_message_not_found")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": {"code": 404, "message": "Source message not found"}},
            )
        msg_data = dict(msg_row)

        # ``author_id`` is copied verbatim from the authoritative msg_messages
        # row. A malformed-but-coercible value (7.0 for caller 7, True for
        # caller 1) compares equal to a non-author's id under a loose ``!=``,
        # letting a stranger convert somebody else's upload into an artifact.
        # Require a genuine int author id and fail closed; type() (not
        # isinstance) also rejects bool, which is an int subclass.
        author_id = msg_data["author_id"]
        if type(author_id) is not int or author_id != int(current_user.user_id):
            _audit_rejected_upload("not_authorized")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": {"code": 403, "message": "Not authorized"}},
            )

        source_conv_id = msg_data["conversation_id"]
        messaging_mod = api.get_messaging()
        auth_cache = _AuthCache()
        if source_conv_id is not None and not _is_conversation_member(
            messaging_mod, source_conv_id, current_user.user_id, auth_cache
        ):
            # Conversation non-members may still convert the upload if they hold
            # the server-level ``artifact.create`` permission (e.g. a server
            # admin acting on a channel they don't personally participate in).
            if not _require_server_permission(
                current_user.user_id, server_id, "artifact.create", auth_cache
            ):
                _audit_rejected_upload("not_authorized")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"error": {"code": 403, "message": "Not authorized"}},
                )

        # The artifact must remain attached to the source message's
        # conversation and its server/channel scope. Accepting arbitrary target
        # IDs lets a caller move an attachment across conversations.
        source_conv_id = msg_data.get("conversation_id")
        if source_conv_id is None:
            _audit_rejected_upload("invalid_scope")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": {
                        "code": 400,
                        "message": "Source message has no conversation",
                    }
                },
            )
        source_conv_id = int(source_conv_id)
        if conversation_id is not None and conversation_id != source_conv_id:
            _audit_rejected_upload("scope_mismatch")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": {
                        "code": 400,
                        "message": "conversation_id must match the source message",
                    }
                },
            )
        conversation_row = db.fetch_one(
            "SELECT metadata FROM msg_conversations WHERE id = ?",
            (source_conv_id,),
        )
        conversation_metadata: Dict[str, Any] = {}
        if conversation_row and conversation_row.get("metadata"):
            try:
                parsed_metadata = json.loads(conversation_row["metadata"])
                if isinstance(parsed_metadata, dict):
                    conversation_metadata = parsed_metadata
            except (TypeError, ValueError):
                _audit_rejected_upload("invalid_conversation_metadata")
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail={
                        "error": {
                            "code": 500,
                            "message": "Source conversation metadata is invalid",
                        }
                    },
                )
        # ``_validate_artifact_scope`` reads this same conversation row to
        # validate/normalize the scope. Hand it the dict already parsed above
        # through the per-request auth cache so a convert-upload request
        # deserializes the stored JSON exactly once. The validator's live-row
        # gate still runs, so scope authorization is unchanged.
        if conversation_row is not None:
            auth_cache.conversation_metadata[source_conv_id] = conversation_metadata
        source_server_id = conversation_metadata.get("server_id")
        source_channel_id = conversation_metadata.get("channel_id")
        if (
            server_id is not None
            and source_server_id is not None
            and int(server_id) != int(source_server_id)
        ):
            _audit_rejected_upload("scope_mismatch")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": {
                        "code": 400,
                        "message": "server_id must match the source conversation",
                    }
                },
            )
        if (
            channel_id is not None
            and source_channel_id is not None
            and int(channel_id) != int(source_channel_id)
        ):
            _audit_rejected_upload("scope_mismatch")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": {
                        "code": 400,
                        "message": "channel_id must match the source conversation",
                    }
                },
            )
        conversation_id = source_conv_id
        server_id = int(source_server_id) if source_server_id is not None else server_id
        channel_id = (
            int(source_channel_id) if source_channel_id is not None else channel_id
        )
        conversation_id, channel_id, server_id = _validate_artifact_scope(
            conversation_id, channel_id, server_id, auth_cache
        )
        # Re-run authorization against the actual source scope after deriving
        # it from the database, rather than authorizing an omitted target scope.
        _authorize_scope(
            current_user.user_id,
            conversation_id,
            server_id,
            "artifact.create",
            author_id=current_user.user_id,
            cache=auth_cache,
        )

        manager = _get_manager()
        try:
            _require_artifact_capability(ArtifactType.UPLOAD)
        except HTTPException:
            _audit_rejected_upload("artifact_capability_unavailable")
            raise
        artifact = manager.convert_upload_to_artifact(
            attachment=attachment,
            conversation_id=conversation_id,
            author_id=current_user.user_id,
            title=body.title,
            server_id=server_id,
            channel_id=channel_id,
        )

        # Conversion writes a persistent artifact. Leave a queryable
        # audit row so the server-authenticated actor and the created
        # artifact stay recoverable during investigation; a refused
        # conversion never reaches this point. The actor comes from
        # the verified token, never from a caller-supplied value.
        log_admin_mutation(
            request,
            int(current_user.user_id),
            "artifact.convert_upload",
            "artifact",
            artifact.id,
            details={
                "attachment_id": attachment_id,
                "conversation_id": conversation_id,
                "server_id": server_id,
                "channel_id": channel_id,
            },
        )

        author = {
            "id": str(current_user.user_id),
            "username": current_user.username,
        }
        _emit_artifact_message(ArtifactResponse.model_validate(artifact), author)

        return _artifact_response(current_user.user_id, artifact, auth_cache=auth_cache)
    except HTTPException:
        raise
    except Exception as e:
        _audit_rejected_upload("conversion_failed")
        logger.error(f"Failed to convert upload: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
