from typing import Annotated, List, Optional

from fastapi import APIRouter, HTTPException, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.request_guards import MISSING_REQUEST
from src.core.security.hardening import HardeningViolation
from src.api.schemas.auth import SensitiveActionConfirm
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse
from src.api.schemas.policy_types import UIText
from src.api.routes.users.helpers import require_user_token

from .helpers import require_user_reauth

# User self-service device-trust mutations are security-state changes:
# record them in the shared audit sink with the token-authenticated actor
# and the device (fingerprint) the operator changed.
from src.api.routes.admin._audit import log_admin_mutation

router = APIRouter()


class DeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID
    name: Optional[str] = None
    device_type: Optional[str] = None
    trusted: bool = False
    first_seen_at: int = 0
    last_seen_at: int = 0


class RenameDeviceRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    name: UIText = Field(..., min_length=1, max_length=64)


class TrustDeviceRequest(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    # The fingerprint of the device to (un)trust. Must be a device this user
    # has actually authenticated from; trusting an unknown fingerprint is a
    # no-op (404), never a silent success.
    fingerprint: str = Field(..., min_length=8, max_length=256)
    # Trusting a device waives the 2FA challenge at login: a durable
    # second-factor bypass. Optional at the schema level so older clients get
    # the uniform 401 step-up error instead of a 422.
    confirm_password: Optional[str] = Field(None, max_length=200)


def _get_auth():
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )
    return auth


def _get_devices(
    user_id: int,
    limit: int | None = None,
    offset: int = 0,
    before_id: Optional[str] = None,
):
    # Only the listing endpoint needs the rows. Callers that just mutate a
    # device use _get_auth() directly so they do not pay for a full
    # SELECT * FROM auth_devices plus a decrypt of every device's PII fields.
    auth = _get_auth()
    if before_id is None:
        return auth, auth.get_devices(user_id, limit=limit, offset=offset)
    return auth, auth.get_devices(
        user_id, limit=limit, offset=offset, before_id=before_id
    )


@router.get(
    "/devices",
    response_model=List[DeviceResponse],
    summary="List known devices",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def list_devices(
    current_user: TokenInfo = Depends(get_current_user),
    # A device list is unbounded in size (one row per login device). Bound
    # both the page and the walk depth so one request cannot dump every row.
    limit: int = Query(200, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    before_id: Annotated[
        Optional[str],
        Query(max_length=32, description="Keyset cursor: id of the last device seen"),
    ] = None,
) -> List[DeviceResponse]:
    require_user_token(current_user)
    try:
        _, devices = _get_devices(
            current_user.user_id, limit=limit, offset=offset, before_id=before_id
        )
    except HardeningViolation as exc:
        # CWE-209: keep the exception detail in the server log only. A client
        # gets a stable, generic message; the reason for the rejection is never
        # interpolated into the response body.
        logger.warning("Rejected device list request: %s", exc)
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid device list cursor"}},
        ) from exc
    return [
        DeviceResponse(
            id=SnowflakeID(d.id),
            name=d.name,
            device_type=d.device_type,
            trusted=bool(getattr(d, "trusted", False)),
            first_seen_at=d.first_seen_at,
            last_seen_at=d.last_seen_at,
        )
        for d in devices
    ]


@router.patch(
    "/devices/{device_id}",
    response_model=SuccessResponse,
    summary="Rename a device",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid device ID or name"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Device not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def rename_device(
    device_id: SnowflakeID,
    body: RenameDeviceRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    require_user_token(current_user)
    auth = _get_auth()
    if not auth.rename_device(current_user.user_id, int(device_id), body.name):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Device not found"}},
        )
    return SuccessResponse(success=True, message=None)


@router.delete(
    "/devices/{device_id}",
    response_model=SuccessResponse,
    summary="Revoke (forget) a device",
    description=(
        "Removes the device and revokes all sessions created from it. "
        "A revoked device loses trusted status implicitly."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Invalid device ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Device not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def revoke_device(
    device_id: SnowflakeID,
    current_user: TokenInfo = Depends(get_current_user),
    body: SensitiveActionConfirm | None = None,
) -> SuccessResponse:
    require_user_token(current_user)
    # Forgetting a device revokes every session created from it; a stolen
    # session must not be able to kick the owner's devices off. Confirm the
    # ACTOR's password before resolving the device id. The optional body keeps
    # older clients on the uniform 401 instead of a 422.
    require_user_reauth(current_user.user_id, getattr(body, "confirm_password", None))
    auth = _get_auth()
    if not auth.revoke_device(current_user.user_id, int(device_id)):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Device not found"}},
        )
    return SuccessResponse(success=True, message=None)


@router.post(
    "/devices/trust",
    response_model=SuccessResponse,
    summary="Mark a device as trusted (2FA skip)",
    description=(
        "Trusted devices skip the 2FA challenge at login. Only devices this "
        "account has previously authenticated from can be trusted; trusting "
        "an unknown fingerprint returns 404."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Invalid fingerprint"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Device not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def trust_device(
    body: TrustDeviceRequest,
    current_user: TokenInfo = Depends(get_current_user),
    request: Request = MISSING_REQUEST,
) -> SuccessResponse:
    require_user_token(current_user)
    # Trusting a device permanently skips 2FA for it: the highest-impact
    # device mutation. A valid session is not the live credential, so verify
    # the actor's password before any device lookup.
    require_user_reauth(current_user.user_id, body.confirm_password)
    auth = _get_auth()
    if not auth.trust_device(current_user.user_id, body.fingerprint):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Device not found"}},
        )
    # Audit the successful mutation. The actor is the identity the
    # server authenticated for this request (verified user token), never
    # a caller-supplied value; the fingerprint identifies the device.
    log_admin_mutation(
        request,
        int(current_user.user_id),
        "security.device.trust",
        "device",
        details={"fingerprint": body.fingerprint},
    )
    return SuccessResponse(success=True, message=None)


@router.post(
    "/devices/untrust",
    response_model=SuccessResponse,
    summary="Remove trusted status from a device",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid fingerprint"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Device not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def untrust_device(
    body: TrustDeviceRequest,
    current_user: TokenInfo = Depends(get_current_user),
    request: Request = MISSING_REQUEST,
) -> SuccessResponse:
    require_user_token(current_user)
    auth = _get_auth()
    if not auth.untrust_device(current_user.user_id, body.fingerprint):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Device not found"}},
        )
    # Audit the successful mutation. The actor is the identity the
    # server authenticated for this request (verified user token), never
    # a caller-supplied value; the fingerprint identifies the device.
    log_admin_mutation(
        request,
        int(current_user.user_id),
        "security.device.untrust",
        "device",
        details={"fingerprint": body.fingerprint},
    )
    return SuccessResponse(success=True, message=None)
