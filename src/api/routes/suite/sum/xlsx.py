"""XLSX import and export."""

from src.core.security.hardening import parse_id
from typing import Optional

from fastapi import Depends, HTTPException, Query, Request
from pydantic import ValidationError

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.request_guards import read_body_capped
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.common import ErrorResponse
from src.api.schemas.sum import (
    MAX_BASE64_UPLOAD_CHARS,
    SumCsvImportResponse,
    SumXlsxExportResponse,
    SumXlsxImportRequest,
)
from .helpers import _error, resolve_manager as _manager
from .router import router

# Upload payload ceiling, kept in step with the workbook file-upload sibling in
# ``files.py``. ``import_xlsx`` used to declare ``SumXlsxImportRequest`` as a
# FastAPI body parameter, which makes FastAPI buffer the *entire* JSON document
# via ``request.body()`` before this handler runs. A multi-gigabyte base64
# ``content`` field was therefore fully materialised in memory before the
# encoded-size ceiling could be checked. Read the body through
# ``read_body_capped`` instead and validate the bounded bytes ourselves. Both
# ceilings are module constants so tests can lower them.
MAX_XLSX_UPLOAD_ENCODED_LEN = MAX_BASE64_UPLOAD_CHARS

# The JSON envelope around the base64 ``content`` field carries only the small
# ``base_revision`` field. Leave generous headroom so the body ceiling cannot
# reject an otherwise valid import, but derive it from the encoded cap so a
# lowered cap takes effect here too.
_XLSX_BODY_JSON_OVERHEAD = 64 * 1024


@router.get(
    "/workbooks/{workbook_id}/xlsx",
    response_model=SumXlsxExportResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def export_xlsx(
    workbook_id: str,
    sheet_id: Optional[str] = Query(None, max_length=32),
    current_user: TokenInfo = Depends(get_current_user),
) -> SumXlsxExportResponse:
    # See files.download_file: the manager authorizes on ``user_id``, which for
    # a bot credential is the owner. Reject bot credentials up front.
    require_user_token(current_user)
    try:
        sheet = parse_id(sheet_id, "sheet_id") if sheet_id else None
        return SumXlsxExportResponse.model_validate(
            _manager().export_xlsx(
                current_user.user_id, parse_id(workbook_id, "workbook_id"), sheet
            )
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid workbook id") from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/xlsx",
    response_model=SumCsvImportResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        413: {"model": ErrorResponse, "description": "File is too large"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def import_xlsx(
    workbook_id: str,
    sheet_id: str,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumCsvImportResponse:
    # See export_xlsx: the manager authorizes this WRITE on ``user_id``, which
    # for a bot credential is the owner. Reject bot credentials before they can
    # mutate cells in the owner's private workbook.
    require_user_token(current_user)
    # SECURITY: do not let FastAPI buffer the whole (potentially multi-gigabyte)
    # JSON body. Stream through the endpoint-level cap and fail the instant the
    # running byte count crosses it; only then validate the bounded bytes.
    raw_body = await read_body_capped(
        request, MAX_XLSX_UPLOAD_ENCODED_LEN + _XLSX_BODY_JSON_OVERHEAD
    )
    try:
        body = SumXlsxImportRequest.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request body"}},
        ) from exc
    try:
        return SumCsvImportResponse.model_validate(
            _manager().import_xlsx(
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
