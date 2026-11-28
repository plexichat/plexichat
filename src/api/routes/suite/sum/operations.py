"""Viewport reads, mutations, sorting, and replay."""

from fastapi import Depends, HTTPException, Query, Request
from pydantic import ValidationError

from src.api.request_guards import read_body_capped

from src.core.security.hardening import parse_id

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.common import ErrorResponse, SnowflakeID
from src.api.schemas.sum import (
    SumCellOperationRequest,
    SumOperationResponse,
    SumReplayOperation,
    SumReplayResponse,
    SumSortRequest,
    SumSortResponse,
    SumViewportResponse,
)
from .helpers import _error, resolve_manager as _manager
from .router import router

#: ``filters`` is a caller-supplied, JSON-encoded list of criteria carried in
#: the query string (not the request body, which the API's body cap covers).
#: Without a ceiling a caller can make us allocate a multi-megabyte string and
#: ``json.loads`` it into a huge Python object before the manager's
#: ``filters[:50]`` slice ever bounds the work.
#: 50 small criteria are all the manager consumes, so a few KiB is generous.
MAX_VIEWPORT_FILTERS_JSON_LENGTH = 8 * 1024

# A cell operation carries a list of up to 2000 cells, and each cell value
# is bounded to 100_000 characters at the manager boundary. A Pydantic
# body parameter makes FastAPI buffer the whole JSON document via
# ``request.body()`` before those ceilings can run, so cap the serialized
# body while it streams and validate the bounded bytes ourselves. Keep the
# ceilings as public module constants so the streaming-cap regression can
# lower them without touching the schema or the manager.
MAX_OPERATION_CELLS = 2000
MAX_OPERATION_CELL_VALUE_CHARS = 100_000
MAX_OPERATION_BODY_JSON_OVERHEAD = 64 * 1024
MAX_OPERATION_BODY_BYTES = (
    MAX_OPERATION_CELLS * (MAX_OPERATION_CELL_VALUE_CHARS + 8192)
    + MAX_OPERATION_BODY_JSON_OVERHEAD
)


@router.get(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/viewport",
    response_model=SumViewportResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def read_viewport(
    workbook_id: str,
    sheet_id: str,
    row_start: int = Query(0, ge=0),
    row_end: int = Query(50, ge=1),
    column_start: int = Query(0, ge=0),
    column_end: int = Query(20, ge=1),
    filters: str = Query(
        "",
        max_length=MAX_VIEWPORT_FILTERS_JSON_LENGTH,
        description="JSON-encoded list of filter criteria",
    ),
    current_user: TokenInfo = Depends(get_current_user),
) -> SumViewportResponse:
    # Defence in depth: FastAPI enforces ``max_length`` on the request path,
    # but direct callers (and any future framework change that skips that
    # validation) must not be able to hand an unbounded blob to ``json.loads``.
    if filters and len(filters) > MAX_VIEWPORT_FILTERS_JSON_LENGTH:
        raise HTTPException(status_code=400, detail="filters JSON is too large")
    try:
        import json as json_module

        parsed_filters = None
        if filters and filters.strip():
            try:
                parsed_filters = json_module.loads(filters)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid filters JSON")
            if not isinstance(parsed_filters, list):
                raise HTTPException(status_code=400, detail="filters must be a list")
        # Every other PlexiSum route module parses string IDs with the shared
        # ASCII-only, snowflake-bounded gate. Bare ``int()`` here is a parser
        # differential: it silently accepts Unicode digit homoglyphs
        # (``"٤٢"``/``"４２"`` -> 42), PEP 515 separators (``"1_0"`` -> 10),
        # signs and 128-bit values, letting a caller address another user's
        # workbook/sheet through an ID the rest of the API rejects.
        result = _manager().read_viewport(
            current_user.user_id,
            parse_id(workbook_id, "workbook_id"),
            parse_id(sheet_id, "sheet_id"),
            row_start,
            row_end,
            column_start,
            column_end,
            parsed_filters,
        )
        return SumViewportResponse.model_validate(result)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/operations",
    response_model=SumOperationResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        413: {"model": ErrorResponse, "description": "Operation is too large"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def apply_operation(
    request: Request,
    workbook_id: str,
    sheet_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumOperationResponse:
    # See sheets.create_sheet/download_file: the manager authorizes this WRITE
    # on ``current_user.user_id``, which for a bot credential is the owner.
    # Reject bot tokens before they can mutate the owner's private workbook.
    require_user_token(current_user)
    # SECURITY: a Pydantic body parameter makes FastAPI buffer the *entire*
    # JSON document via ``request.body()`` before this handler runs, so a
    # multi-gigabyte ``cells`` list was fully materialised in memory before
    # the cell-count/value-length ceilings could be checked. Read the body
    # incrementally and fail the instant the running byte count crosses
    # the cap, then validate the bounded bytes ourselves.
    raw_body = await read_body_capped(request, MAX_OPERATION_BODY_BYTES)
    try:
        body = SumCellOperationRequest.model_validate_json(raw_body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid request body"}},
        ) from exc
    try:
        result = _manager().apply_operation(
            current_user.user_id,
            parse_id(workbook_id, "workbook_id"),
            parse_id(sheet_id, "sheet_id"),
            body.operation_id,
            body.operation_type,
            body.base_revision,
            body.cells,
        )
        return SumOperationResponse.model_validate(result)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/sort",
    response_model=SumSortResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def sort_range(
    workbook_id: str,
    sheet_id: str,
    body: SumSortRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumSortResponse:
    """Stable-sort a row range by a column's computed value."""
    # See apply_operation/download_file: sort_range is an owner-scoped WRITE
    # (the manager materialises the workbook with ``mutation=True``) authorized
    # on ``current_user.user_id``, which for a bot credential is the human
    # owner. Reject bot tokens at the HTTP boundary before they can rewrite
    # cells in the owner's private workbook.
    require_user_token(current_user)
    try:
        result = _manager().sort_range(
            current_user.user_id,
            parse_id(workbook_id, "workbook_id"),
            parse_id(sheet_id, "sheet_id"),
            body.column,
            body.start_row,
            body.end_row,
            body.direction,
            body.base_revision,
        )
        return SumSortResponse.model_validate(result)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.get(
    "/workbooks/{workbook_id}/operations",
    response_model=SumReplayResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def replay_operations(
    workbook_id: str,
    after_revision: int = Query(0, ge=0),
    limit: int = Query(500, ge=1, le=1000),
    current_user: TokenInfo = Depends(get_current_user),
) -> SumReplayResponse:
    try:
        workbook_pk = parse_id(workbook_id, "workbook_id")
        operations = _manager().replay_operations(
            current_user.user_id, workbook_pk, after_revision, limit
        )
        return SumReplayResponse(
            workbook_id=SnowflakeID(workbook_pk),
            after_revision=after_revision,
            operations=[SumReplayOperation.model_validate(op) for op in operations],
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid workbook id") from exc
    except Exception as exc:
        raise _error(exc) from exc
