"""Workbook file download/upload and CSV import/export."""

from src.core.security.hardening import parse_id
from fastapi import Depends, HTTPException, Request
from pydantic import ValidationError

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.request_guards import read_body_capped
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.common import ErrorResponse
from src.api.schemas.sum import (
    MAX_BASE64_UPLOAD_CHARS,
    SumCsvExportResponse,
    SumCsvImportRequest,
    SumCsvImportResponse,
    SumWorkbookFileResponse,
    SumWorkbookUploadRequest,
    SumWorkbookUploadResponse,
)
from .helpers import _error, resolve_manager as _manager
from .router import router

# Upload payload ceilings, kept in step with the PlexiStash upload route. The
# encoded (base64) ceiling is checked before decoding; the decoded ceiling is
# checked afterwards so a valid base64 payload cannot exceed the stored media
# limits. Leave generous headroom for the small JSON metadata fields around
# ``content`` so the streaming body cap cannot reject a legitimate upload.
MAX_UPLOAD_ENCODED_LEN = MAX_BASE64_UPLOAD_CHARS
MAX_UPLOAD_DECODED_BYTES = 50 * 1024 * 1024
_SUM_BODY_JSON_OVERHEAD = 64 * 1024

# CSV imports carry a plain-text cell blob up to 2 MB. Keep the ceiling as a
# public module constant so the streaming-cap regression can lower it without
# touching the schema, and leave the same JSON metadata headroom as uploads.
MAX_CSV_IMPORT_CHARS = 2_000_000
MAX_CSV_BODY_JSON_OVERHEAD = 64 * 1024


@router.get(
    "/workbooks/{workbook_id}/file",
    response_model=SumWorkbookFileResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def download_file(
    workbook_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumWorkbookFileResponse:
    """Download the current ``.plexisum`` workbook file (authorization rechecked)."""
    # A bot token's ``user_id`` is its human owner, and the manager below
    # authorizes this read by comparing that value to sum_workbooks.owner_id.
    # Without this gate a bot credential is handed the owner's private file.
    require_user_token(current_user)
    try:
        result = _manager().download_file(
            current_user.user_id, parse_id(workbook_id, "workbook_id")
        )
        return SumWorkbookFileResponse.model_validate(result)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid workbook id") from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/file",
    response_model=SumWorkbookUploadResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        413: {"model": ErrorResponse, "description": "File is too large"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def upload_file(
    request: Request,
    workbook_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumWorkbookUploadResponse:
    """Replace the workbook file with an uploaded ``.plexisum`` file."""
    # See download_file: this WRITE publishes a whole replacement blob and the
    # manager authorizes it on ``current_user.user_id``, which for a bot
    # credential is the owner. Without this gate a bot token passes the owner
    # check and can replace the owner's private workbook file. PlexiSum is an
    # owner-scoped, human-only feature; match the sibling import/export routes.
    require_user_token(current_user)
    # SECURITY: a Pydantic body parameter makes FastAPI buffer the *entire*
    # JSON document via ``request.body()`` before this handler runs, so a
    # multi-gigabyte base64 ``content`` field was fully materialised in memory
    # before the encoded-size ceiling below could be checked. Read the body
    # incrementally instead and fail the instant the ceiling is crossed, then
    # validate the bounded bytes ourselves.
    raw_body = await read_body_capped(
        request, MAX_UPLOAD_ENCODED_LEN + _SUM_BODY_JSON_OVERHEAD
    )
    try:
        body = SumWorkbookUploadRequest.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request body"}},
        ) from exc

    try:
        import base64 as base64_module

        raw = body.content
        if raw.startswith("data:"):
            # Accept only a base64 data URL. Do not silently discard invalid
            # characters: permissive decoding can turn malformed input into a
            # different valid SQLite file.
            comma = raw.find(",")
            if comma == -1 or ";base64" not in raw[:comma].lower():
                raise HTTPException(status_code=400, detail="Invalid file payload")
            encoded = raw[comma + 1 :]
        else:
            encoded = raw
        if len(encoded) > MAX_UPLOAD_ENCODED_LEN:
            raise HTTPException(status_code=413, detail="Workbook file is too large")
        try:
            raw = base64_module.b64decode(encoded, validate=True)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail="Invalid base64 payload"
            ) from exc
        if len(raw) > MAX_UPLOAD_DECODED_BYTES:
            raise HTTPException(status_code=413, detail="Workbook file is too large")
        result = _manager().upload_file(
            current_user.user_id,
            parse_id(workbook_id, "workbook_id"),
            raw,
            body.base_revision,
        )
        return SumWorkbookUploadResponse.model_validate(result)
    except HTTPException:
        raise
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid workbook id") from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.get(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/csv",
    response_model=SumCsvExportResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def export_csv(
    workbook_id: str,
    sheet_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumCsvExportResponse:
    # See download_file: the manager authorizes on ``current_user.user_id``,
    # which for a bot is the owner. Reject bot credentials up front.
    require_user_token(current_user)
    try:
        return SumCsvExportResponse.model_validate(
            _manager().export_csv(
                current_user.user_id,
                parse_id(workbook_id, "workbook_id"),
                parse_id(sheet_id, "sheet_id"),
            )
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/csv",
    response_model=SumCsvImportResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        413: {"model": ErrorResponse, "description": "Import is too large"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def import_csv(
    request: Request,
    workbook_id: str,
    sheet_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumCsvImportResponse:
    # See download_file: the manager authorizes this WRITE on
    # ``current_user.user_id``, which for a bot credential is the owner. Without
    # this gate a bot token could overwrite cells in its owner's private
    # workbook. PlexiSum is an owner-scoped, human-only feature.
    require_user_token(current_user)
    # SECURITY: a Pydantic body parameter makes FastAPI buffer the *entire*
    # JSON document via ``request.body()`` before this handler runs, so a
    # multi-gigabyte ``content`` field was fully materialised before the 2 MB
    # ceiling could be checked. Read incrementally and fail the instant the
    # running byte count crosses the cap, then validate the bounded bytes.
    raw_body = await read_body_capped(
        request, MAX_CSV_IMPORT_CHARS + MAX_CSV_BODY_JSON_OVERHEAD
    )
    try:
        body = SumCsvImportRequest.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request body"}},
        ) from exc
    try:
        return SumCsvImportResponse.model_validate(
            _manager().import_csv(
                current_user.user_id,
                parse_id(workbook_id, "workbook_id"),
                parse_id(sheet_id, "sheet_id"),
                body.content,
                body.base_revision,
            )
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc
