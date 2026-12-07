"""Email verification routes.

POST /auth/verify-email       — consume an email-verification token.
POST /auth/resend-verification — re-send the verification email.

Both are public endpoints (whitelisted in the authentication middleware) and
rate limited via the route rate-limit config ("POST /auth/verify-email",
"POST /auth/resend-verification").
"""

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel, Field, field_validator

from src.core.security.hardening import reject_control_characters

import src.api as api
import utils.logger as logger
from src.api.schemas.common import ErrorResponse, SuccessResponse

router = APIRouter(tags=["Email Verification"])


class VerifyEmailRequest(BaseModel):
    # Public endpoint: bound the token that is hashed/looked up so an
    # anonymous caller cannot force work proportional to an arbitrary body.
    token: str = Field(
        ..., min_length=1, max_length=512, description="Email verification token"
    )

    @field_validator("token")
    @classmethod
    def _clean_token(cls, value: str) -> str:
        return reject_control_characters(value.strip(), "token")


class ResendVerificationRequest(BaseModel):
    email: str = Field(
        ..., min_length=3, max_length=320, description="Account email address"
    )

    @field_validator("email")
    @classmethod
    def _clean_email(cls, value: str) -> str:
        return reject_control_characters(value.strip(), "email")


@router.post(
    "/verify-email",
    response_model=SuccessResponse,
    summary="Verify an email address",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def verify_email(body: VerifyEmailRequest) -> SuccessResponse:
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    try:
        verified = auth.verify_email(body.token.strip())
    except Exception as e:
        logger.error(f"Email verification failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    if not verified:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": "Invalid or expired verification token",
                }
            },
        )

    return SuccessResponse(success=True, message="Email verified")


@router.post(
    "/resend-verification",
    response_model=SuccessResponse,
    summary="Resend the email verification message",
    responses={
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def resend_verification(
    body: ResendVerificationRequest, background_tasks: BackgroundTasks
) -> SuccessResponse:
    """Request a fresh verification email.

    Enumeration-safe: the response is identical whether or not the address
    exists (or is already verified); the manager simply no-ops in those
    cases. Delivery failures are logged server-side only.
    """
    auth = api.get_auth()
    if not auth:
        logger.error("Auth module not available")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Auth module not available"}},
        )

    def _resend(email_str: str) -> None:
        # Runs AFTER the response has been sent. An existing unverified
        # address pays for a throttle query, token mint, DB writes and a
        # synchronous SMTP send, while a missing/verified address only pays
        # the dummy KDF; inline, that difference was measurable even though
        # the body is uniform. Deferred, every request answers at once.
        try:
            auth.resend_verification(email_str)
        except Exception as e:  # noqa: BLE001 - never leak address state
            logger.warning(f"Verification resend failed for a requested address: {e}")

    background_tasks.add_task(_resend, body.email.strip())
    return SuccessResponse(
        success=True,
        message=(
            "If that address belongs to an unverified account, a "
            "verification email has been sent"
        ),
    )
