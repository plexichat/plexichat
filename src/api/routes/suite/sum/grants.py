"""Workbook and range grant management."""

from src.core.security.hardening import parse_id
from fastapi import Depends, HTTPException, status

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.common import ErrorResponse
from src.api.schemas.sum import (
    SumGrantListResponse,
    SumGrantRequest,
    SumGrantResponse,
    SumRangePermissionListResponse,
    SumRangePermissionRequest,
    SumRangePermissionResponse,
)
from .helpers import _error, resolve_manager as _manager
from .router import router


@router.get(
    "/workbooks/{workbook_id}/grants",
    response_model=SumGrantListResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def list_grants(
    workbook_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumGrantListResponse:
    try:
        items = _manager().list_grants(
            current_user.user_id, parse_id(workbook_id, "workbook_id")
        )
        return SumGrantListResponse(
            items=[SumGrantResponse.model_validate(item) for item in items]
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid workbook id") from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/grants",
    response_model=SumGrantResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def grant_workbook(
    workbook_id: str,
    body: SumGrantRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumGrantResponse:
    # A bot token's ``user_id`` is its human owner; the manager authorizes
    # this WRITE on that id, so reject bot credentials before any write.
    require_user_token(current_user)
    try:
        return SumGrantResponse.model_validate(
            _manager().grant_workbook(
                current_user.user_id,
                parse_id(workbook_id, "workbook_id"),
                int(body.subject_id),
                body.permissions,
                body.expires_at,
            )
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or subject id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.delete(
    "/grants/{grant_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def revoke_grant(
    grant_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> None:
    # A bot token's ``user_id`` is its human owner; the manager authorizes
    # this WRITE on that id, so reject bot credentials before any write.
    require_user_token(current_user)
    try:
        _manager().revoke_grant(current_user.user_id, parse_id(grant_id, "grant_id"))
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid grant id") from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.get(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/range-permissions",
    response_model=SumRangePermissionListResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def list_range_permissions(
    workbook_id: str,
    sheet_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumRangePermissionListResponse:
    try:
        items = _manager().list_range_permissions(
            current_user.user_id,
            parse_id(workbook_id, "workbook_id"),
            parse_id(sheet_id, "sheet_id"),
        )
        return SumRangePermissionListResponse(
            items=[SumRangePermissionResponse.model_validate(item) for item in items]
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.post(
    "/workbooks/{workbook_id}/sheets/{sheet_id}/range-permissions",
    response_model=SumRangePermissionResponse,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def set_range_permission(
    workbook_id: str,
    sheet_id: str,
    body: SumRangePermissionRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> SumRangePermissionResponse:
    # A bot token's ``user_id`` is its human owner; the manager authorizes
    # this WRITE on that id, so reject bot credentials before any write.
    require_user_token(current_user)
    try:
        return SumRangePermissionResponse.model_validate(
            _manager().set_range_permission(
                current_user.user_id,
                parse_id(workbook_id, "workbook_id"),
                parse_id(sheet_id, "sheet_id"),
                body.row_start,
                body.row_end,
                body.column_start,
                body.column_end,
                body.permission,
            )
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or sheet id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc


@router.delete(
    "/workbooks/{workbook_id}/range-permissions/{range_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request data"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "PlexiSum is unavailable"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def remove_range_permission(
    workbook_id: str,
    range_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> None:
    # A bot token's ``user_id`` is its human owner; the manager authorizes
    # this WRITE on that id, so reject bot credentials before any write.
    require_user_token(current_user)
    try:
        _manager().remove_range_permission(
            current_user.user_id,
            parse_id(workbook_id, "workbook_id"),
            parse_id(range_id, "range_id"),
        )
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400, detail="Invalid workbook or range id"
        ) from exc
    except Exception as exc:
        raise _error(exc) from exc
