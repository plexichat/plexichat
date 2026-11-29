"""Artifact export and op-log replay endpoints."""

from __future__ import annotations

from typing import Any, Dict

import utils.logger as logger
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.request_guards import MISSING_REQUEST
from src.api.routes.admin._audit import log_admin_mutation
from src.api.routes.users.helpers import require_user_token
from src.core.artifacts.export.security import (
    UnsafeExportInput,
    bound_export_text,
    bounded_chunks,
    content_disposition_header,
    enforce_export_limit,
)
from src.core.artifacts.storage import (
    ArtifactAccessDenied,
    authorize_artifact_access,
)

from ...artifacts_export import (
    _artifact_export_html,
    _artifact_export_markdown,
    _artifact_export_odt,
    _artifact_export_pdf,
    _artifact_export_text,
    _artifact_native_bytes,
)
from ...artifacts_helpers import (
    _AuthCache,
    _authorize_scope,
    _get_artifact_scope,
    _get_manager,
    _require_artifact_capability,
)
from ..constants import EXPORT_MIME_MAP
from ..validation import validate_export_format
from .common import parse_artifact_id

router = APIRouter(prefix="/artifacts", tags=["Artifacts"])

# Emit exports in bounded pieces so the ASGI server can flush incrementally
# instead of holding one potentially very large blob as a single response
# chunk. Rendering still completes up front, so failures remain reportable as
# HTTP 500 before any headers are sent.
_EXPORT_CHUNK_BYTES = 64 * 1024

# A single export materialises the artifact's full content (text extraction,
# HTML/PDF/ODT rendering and native serialisation) before the byte budget can
# be enforced. The global per-user request ceiling (10k/min) is far too high to
# bound that CPU/IO amplification when one user repeatedly exports a large
# artifact, so charge a dedicated bounded counter before entering the renderer.
MAX_EXPORTS_PER_MINUTE = 20
EXPORT_RATE_LIMIT_WINDOW_SECONDS = 60


def _check_export_rate_limit(user_id: int) -> None:
    """Charge a per-user bucket before an expensive artifact export.

    Uses the shared rate-limit helper (which keeps a bounded in-memory counter
    when Valkey is unavailable) and fails closed if the limiter itself errors,
    so a store outage cannot silently reopen an unbounded export corridor.
    """
    try:
        from src.core.database import check_rate_limit

        allowed, _remaining = check_rate_limit(
            f"artifacts:export:{user_id}",
            MAX_EXPORTS_PER_MINUTE,
            EXPORT_RATE_LIMIT_WINDOW_SECONDS,
        )
    except Exception as e:
        logger.error(f"Artifact export rate limit unavailable: {e}")
        raise HTTPException(
            status_code=503,
            detail={
                "error": {
                    "code": 503,
                    "message": "Artifact exports temporarily unavailable",
                }
            },
        ) from e
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": "Too many artifact exports. Please slow down.",
                }
            },
        )


@router.get(
    "/{artifact_id}/export",
    response_class=Response,
    summary="Export an artifact",
)
async def _export_artifact_impl(
    artifact_id: str,
    export_format: str = Query("html", alias="export_format", max_length=32),
    current_user: TokenInfo = Depends(get_current_user),
    request: Request = MISSING_REQUEST,
) -> Response:
    """Export an artifact as a downloadable file in the requested format.

    Supported formats: html, pdf, md, odt, txt, plexiscribe (native),
    plexiscript, plexiboard.

    Returns the rendered bytes directly with the correct ``Content-Type`` and a
    ``Content-Disposition: attachment`` header so browsers offer a real file
    download (rather than a base64-encoded JSON envelope).
    """
    # The export budget is keyed by ``current_user.user_id``; a bot token
    # carries its owner's id, so reject it before spending the owner's budget.
    require_user_token(current_user)
    try:
        aid = parse_artifact_id(artifact_id)

        export_format = validate_export_format(export_format)

        manager = _get_manager()
        artifact = manager.get(aid)
        if artifact is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": {"code": 404, "message": "Artifact not found"}},
            )

        auth_cache = _AuthCache()

        def _can_access(
            *,
            user_id: int,
            conversation_id: int | None,
            server_id: int | None,
            author_id: int | None,
            permission: str,
        ) -> bool:
            """Adapt this route's scope check to the artifact access guard."""
            try:
                _authorize_scope(
                    user_id,
                    conversation_id,
                    server_id,
                    permission,
                    author_id=author_id,
                    cache=auth_cache,
                )
            except HTTPException:
                return False
            return True

        # The guard also binds the fetched record to the requested id, closing
        # the IDOR where a lookup helper hands back a different artifact.
        try:
            authorize_artifact_access(
                requested_id=aid,
                artifact=artifact,
                user_id=current_user.user_id,
                can_access=_can_access,
                permission="artifact.view",
            )
        except ArtifactAccessDenied as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": {"code": 403, "message": "Not authorized"}},
            ) from exc
        _require_artifact_capability(artifact.artifact_type)

        # Charge the dedicated per-user budget only after the cheap rejections
        # (bad id, access guard, capability) and before any content is
        # extracted or rendered, so rejected requests never spend CPU on a
        # full serialisation and never consume the export allowance.
        _check_export_rate_limit(current_user.user_id)

        payload = artifact.payload or {}
        artifact_type_value = artifact.artifact_type.value
        text = bound_export_text(
            _artifact_export_text(artifact_type_value, payload, artifact.summary)
        )

        if (
            export_format == "plexiscribe"
            and artifact.artifact_type.value == "plexiscribe"
        ):
            data = _artifact_native_bytes(payload.get("document"))
        elif (
            export_format == "plexiscript"
            and artifact.artifact_type.value == "plexiscript"
        ):
            data = _artifact_native_bytes(
                payload.get("source") or payload.get("content")
            )
        elif (
            export_format == "plexiboard"
            and artifact.artifact_type.value == "whiteboard"
        ):
            data = _artifact_native_bytes(payload.get("board"))
        elif export_format == "txt":
            data = text.encode("utf-8", "replace")
        elif export_format == "md":
            data = _artifact_export_markdown(artifact, text).encode("utf-8", "replace")
        elif export_format == "html":
            data = _artifact_export_html(artifact, artifact_type_value, payload).encode(
                "utf-8", "replace"
            )
        elif export_format == "pdf":
            data = _artifact_export_pdf(artifact, text)
        elif export_format == "odt":
            data = _artifact_export_odt(artifact, text)
        else:
            data = str(payload).encode("utf-8", "replace")

        content_type = EXPORT_MIME_MAP.get(export_format, "application/octet-stream")
        disposition = content_disposition_header(artifact.title, export_format)

        # Check the whole payload before any response headers are committed;
        # bounded_chunks repeats the check when the iterator is consumed.
        data = enforce_export_limit(data)

        def _chunk_iter() -> Any:
            yield from bounded_chunks(data, chunk_size=_EXPORT_CHUNK_BYTES)

        # Exporting materialises the artifact's full content into a downloaded
        # file: leave a queryable privileged-action row so the actor (the
        # server-authenticated token identity, never a caller-supplied value),
        # the artifact and the requested format stay recoverable. The shared
        # sink writes before any bytes are streamed and never logs content.
        log_admin_mutation(
            request,
            int(current_user.user_id),
            "artifact.export",
            "artifact",
            aid,
            details={"format": export_format, "artifact_type": artifact_type_value},
        )

        return StreamingResponse(
            _chunk_iter(),
            media_type=content_type,
            headers={
                "Content-Disposition": disposition,
                "X-Content-Type-Options": "nosniff",
            },
        )
    except HTTPException:
        raise
    except UnsafeExportInput as e:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={"error": {"code": 413, "message": "Export too large"}},
        ) from e
    except Exception as e:
        logger.error(f"Failed to export artifact {artifact_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Export failed"}},
        )


@router.get(
    "/{artifact_id}/ops",
    response_model=Dict[str, Any],
    summary="List an artifact's persisted ops",
)
async def _list_artifact_ops_impl(
    artifact_id: str,
    after_seq: int = Query(
        0, ge=0, le=2**63 - 1, description="Return only ops with seq > this"
    ),
    limit: int = Query(500, ge=1, le=2000, description="Max ops to return"),
    current_user: TokenInfo = Depends(get_current_user),
) -> Dict[str, Any]:
    """Return the ordered ops log for an artifact.

    Lets clients reconnect to a collaborative artifact without a live WebSocket
    by replaying everything that happened after ``after_seq`` (default: all).
    Each entry is ``{seq, op_type, actor_id, created_at, op}``, the same wire
    shape carried inside ``ARTIFACT_SYNC``.
    """
    try:
        aid = parse_artifact_id(artifact_id)

        # Focused scope read: the ops replay never uses the artifact payload,
        # so avoid SELECT * + full JSON parsing on every request.
        artifact = _get_artifact_scope(aid)
        if artifact is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": {"code": 404, "message": "Artifact not found"}},
            )

        _authorize_scope(
            current_user.user_id,
            artifact.conversation_id,
            artifact.server_id,
            "artifact.view",
            author_id=artifact.author_id,
            cache=_AuthCache(),
        )
        _require_artifact_capability(artifact.artifact_type)

        manager = _get_manager()
        ops = manager.list_ops(aid, after_seq=after_seq, limit=limit)
        return {"artifact_id": str(aid), "ops": ops}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Failed to list ops for artifact {artifact_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
