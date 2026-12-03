"""Storage quota endpoints for the current user."""

from typing import Annotated, Any, Dict, Optional, cast

from fastapi import APIRouter, Depends, HTTPException, Query

from src.api.middleware.authentication import TokenInfo, get_current_user
from src.api.routes.users.helpers import require_user_token
from src.core.security.hardening import HardeningViolation
from src.core.storage_quota import get_manager

import utils.logger as logger

router = APIRouter(prefix="/storage", tags=["Storage"])

# A failed background malware scan stores ``str(e)`` (or raw scanner output)
# under ``media_files.scan_result`` with ``scan_status = "error"``. That text
# can embed an absolute filesystem path, a scanner URL/DSN, SQL fragments or
# credential detail (CWE-209). ``GET /storage/files`` returned each row
# verbatim in a 200 body that the HTTP error middleware's 5xx sanitizer never
# touches. Keep the diagnostic in the server DB; return a stable value to the
# client on ERROR rows while preserving CLEAN/INFECTED/SKIPPED metadata.
_CLIENT_SCAN_ERROR = "Scan unavailable"


def _safe_scan_results(payload: object) -> object:
    """Replace raw scan error text on ERROR rows with a client-safe value."""
    if not isinstance(payload, dict):
        return payload
    files = payload.get("files")
    if not isinstance(files, list):
        return payload
    safe_files: list = []
    changed = False
    for row in files:
        if (
            isinstance(row, dict)
            and str(row.get("scan_status")) == "error"
            and row.get("scan_result")
        ):
            scrubbed = dict(row)
            scrubbed["scan_result"] = _CLIENT_SCAN_ERROR
            safe_files.append(scrubbed)
            changed = True
        else:
            safe_files.append(row)
    if not changed:
        return payload
    safe = dict(payload)
    safe["files"] = safe_files
    return safe


@router.get("/quota", summary="Get my storage usage and limit")
async def get_my_storage_quota(
    current_user: TokenInfo = Depends(get_current_user),
) -> dict:
    require_user_token(current_user)
    try:
        return get_manager().get_status(current_user.user_id)
    except Exception as exc:
        logger.error(
            "Could not read storage quota for user %s: %s",
            current_user.user_id,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": "Storage quota is temporarily unavailable",
                }
            },
        ) from exc


@router.get("/usage", summary="Alias for my storage usage and limit")
async def get_my_storage_usage(
    current_user: TokenInfo = Depends(get_current_user),
) -> dict:
    require_user_token(current_user)
    return await get_my_storage_quota(current_user)


@router.get("/files", summary="List my stored files")
async def list_my_storage_files(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    path: Annotated[Optional[str], Query(max_length=512)] = None,
    before_id: Annotated[
        Optional[str],
        Query(max_length=32, description="Keyset cursor: id of the last file seen"),
    ] = None,
    current_user: TokenInfo = Depends(get_current_user),
) -> dict:
    """List a bounded page of the caller's files, optionally under ``path``.

    ``before_id`` is an optional additive cursor: it continues a listing from
    a row the caller already has instead of walking an OFFSET, and it may not
    be combined with ``offset``.
    """
    require_user_token(current_user)
    try:
        return cast(
            Dict[str, Any],
            _safe_scan_results(
                get_manager().list_user_files(
                    current_user.user_id,
                    limit=limit,
                    offset=offset,
                    path_prefix=path,
                    before_id=before_id,
                )
            ),
        )
    except HardeningViolation as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": str(exc)}},
        ) from exc
    except Exception as exc:
        logger.error(
            "Could not list storage files for user %s: %s",
            current_user.user_id,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Storage listing is unavailable"}
            },
        ) from exc
