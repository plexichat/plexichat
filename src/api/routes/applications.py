"""
Application management API routes.

Handles user application CRUD, bot token management, and interaction responses.
"""

import hashlib
import json
import logging
from typing import Annotated, Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Request, Depends, Query, status

from pydantic import BaseModel, Field, field_validator

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.request_guards import MISSING_REQUEST, read_body_capped
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.common import ErrorResponse, SnowflakeID
from src.core.security.hardening import HardeningViolation, parse_id
from src.api.schemas.policy_types import UIText
from src.core.telemetry.scrubbing import redact_secrets
from src.core import applications
from src.core.database import check_rate_limit
from src.core.ratelimit.manager.principals import normalise_ip_address
from src.utils.net import get_client_ip
from src.core.applications import InteractionResponse, InteractionResponseType
from src.core.applications.exceptions import (
    ApplicationNotFoundError,
    ApplicationAccessDeniedError,
    ApplicationLimitError,
    InvalidApplicationNameError,
    InteractionNotFoundError,
    InteractionExpiredError,
    InteractionAlreadyRespondedError,
    InteractionValidationError,
)
from src.core.auth.exceptions import BotLimitExceededError, UserExistsError


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/applications", tags=["Applications"])

# Listing is a bounded page, not "every row this user has ever created".
MAX_APPLICATION_PAGE_SIZE = 100
MAX_APPLICATION_OFFSET = 100_000
MAX_APPLICATION_FILTER_LENGTH = 128


def _parse_application_id(raw: str) -> int:
    """Parse an application id from the URL as a bounded positive snowflake.

    Bare ``int()`` accepted negatives, zero, values past the signed 64-bit
    snowflake ceiling and Python-only spellings (``"1_2"`` -> 12, Unicode
    decimal homoglyphs such as ``"٤٢"`` -> 42). Those flowed into the
    ownership-checked application lookups as an id the caller never actually
    wrote, a parser differential the rest of the route layer already closes
    via ``parse_id``. Reject non-canonical ids with the endpoint's 400 contract
    before any service call.
    """
    try:
        return parse_id(raw, "application_id")
    except HardeningViolation as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Invalid application ID"}},
        ) from exc


# Minting a replacement client secret hands a fresh bearer secret to the
# caller and invalidates the old one (revoking every OAuth grant minted on
# it) -- exactly the secret-minting rotation the admin access-token
# create/rotate routes gate with a fresh-password step-up
# (``_require_admin_reauth`` in admin/security.py), webhook token
# regeneration now gates the same way (``_require_user_reauth`` in
# webhooks.py), and the same current-password challenge the self-service
# username/email/password changes require. A valid session alone is not
# enough: anyone holding a stolen user session could rotate an
# application's client secret, exfiltrate the new secret, and kill every
# legitimate integration holding the old one without knowing the account
# password. Missing, wrong, and error-path confirmations collapse to one
# public 401; the submitted secret and underlying exception text are never
# logged or returned. Fail closed if the auth module is unavailable.
_USER_REAUTH_REQUIRED_ERROR = "Step-up authentication required"


def _require_user_reauth(user_id, confirm_password) -> None:
    """Fail closed unless ``confirm_password`` re-authenticates this user."""

    def _deny() -> HTTPException:
        return HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {"code": 401, "message": _USER_REAUTH_REQUIRED_ERROR}
            },
        )

    if not isinstance(confirm_password, str) or not confirm_password:
        raise _deny()
    try:
        auth = api.get_auth()
        if not auth:
            raise _deny()
        verified = bool(auth.verify_user_password(user_id, confirm_password))
    except HTTPException:
        raise
    except Exception:
        # Never surface or log the secret (or an exception that may echo it).
        verified = False
    if not verified:
        raise _deny()


# === Schemas ===


class ApplicationResponse(BaseModel):
    """Response schema for an application."""

    id: SnowflakeID
    owner_id: SnowflakeID
    name: str
    description: Optional[str] = None
    icon_emoji: Optional[str] = None
    icon_url: Optional[str] = None
    bot_id: Optional[str] = None
    bot: bool = False
    bot_public: bool = True
    capabilities: Optional[Dict[str, bool]] = None
    allowed_scopes: List[str] = Field(default_factory=list)
    created_at: int

    # Read-time scrub: name/description/icon text are stored free text rendered
    # to the owner through application list and detail reads. Write-time guards
    # only reject UI metacharacters/control characters, so a pasted credential
    # in a legacy row would be echoed verbatim on every read.
    @field_validator("name", "description", "icon_emoji", "icon_url", mode="after")
    @classmethod
    def _scrub_stored_text(cls, value):
        return redact_secrets(value) if value is not None else value


def _validate_redirect_uris(value):
    """Redirect URIs are the OAuth callback allow-list; reject unsafe shapes.

    The rules now live in the applications core so the HTTP schema, the
    manager and the OAuth flow enforce exactly the same thing.
    ``HardeningViolation`` is a ``ValueError`` subclass, so pydantic still
    reports a validation error.
    """
    if value is None:
        return value
    from src.core.applications.validation import validate_redirect_uris

    return validate_redirect_uris(value)


def _validate_description(value):
    """Descriptions share the core ceiling and reject embedded controls."""
    if value is None:
        return value
    from src.core.applications.validation import validate_application_description

    return validate_application_description(value)


def _validate_allowed_scopes(value):
    """Scope ceilings share the core allow-list with the OAuth flow."""
    if value is None:
        return value
    from src.core.applications.oauth.scopes import require_allowed_scopes

    return require_allowed_scopes(value)


class CreateApplicationRequest(BaseModel):
    """Request to create an application."""

    name: UIText
    description: Optional[str] = Field(None, max_length=2000)
    icon_emoji: Optional[str] = Field(None, max_length=16)
    redirect_uris: Optional[List[str]] = Field(None, max_length=20)
    allowed_scopes: Optional[List[str]] = Field(None, max_length=20)
    bot_public: bool = True
    bot_require_code_grant: bool = False

    @field_validator("redirect_uris")
    @classmethod
    def _redirect_uris(cls, value):
        return _validate_redirect_uris(value)

    @field_validator("allowed_scopes")
    @classmethod
    def _allowed_scopes(cls, value):
        return _validate_allowed_scopes(value)

    @field_validator("description")
    @classmethod
    def _description(cls, value):
        return _validate_description(value)


class UpdateApplicationRequest(BaseModel):
    """Request to update an application."""

    name: Optional[UIText] = None
    description: Optional[str] = Field(None, max_length=2000)
    icon_emoji: Optional[str] = Field(None, max_length=16)
    redirect_uris: Optional[List[str]] = Field(None, max_length=20)
    allowed_scopes: Optional[List[str]] = Field(None, max_length=20)
    bot_public: Optional[bool] = None
    bot_require_code_grant: Optional[bool] = None

    @field_validator("redirect_uris")
    @classmethod
    def _redirect_uris(cls, value):
        return _validate_redirect_uris(value)

    @field_validator("allowed_scopes")
    @classmethod
    def _allowed_scopes(cls, value):
        return _validate_allowed_scopes(value)

    @field_validator("description")
    @classmethod
    def _description(cls, value):
        return _validate_description(value)


class BotTokenResponse(BaseModel):
    """Response schema for bot token."""

    token: str
    bot_id: Optional[str] = None


class RegenerateSecretRequest(BaseModel):
    """Step-up body for rotating an application's client secret."""

    # Regenerating mints a fresh client secret, hands it to the caller, and
    # invalidates the old one (revoking every OAuth grant minted on it) --
    # the same secret-minting rotation the admin access-token routes and
    # webhook token regeneration gate with a fresh-password step-up. A
    # stolen user session alone must not be enough to rotate a client
    # secret and exfiltrate the replacement. Optional at the schema level
    # so older clients that post no body still parse and receive the
    # uniform 401 step-up error instead of a 422; the route enforces it
    # server-side. Same 200-char ceiling as the other password-confirmation
    # fields so it cannot push an unbounded value into the KDF. The value
    # is never logged.
    confirm_password: Optional[str] = Field(None, max_length=200)


class InteractionCallbackRequest(BaseModel):
    """Request to respond to an interaction."""

    application_id: SnowflakeID
    type: InteractionResponseType
    data: Optional[Dict[str, Any]] = None


_INTERACTION_CALLBACK_LIMIT = 30
_INTERACTION_CALLBACK_WINDOW_SECONDS = 60

# Interaction callback payloads are attacker-influenced (the caller holds a
# short-lived interaction token) and are persisted as encrypted JSON that every
# client of the message later renders. Without ceilings a single token holder
# could stuff megabytes into ``content`` / ``embeds`` / ``attachments``,
# amplifying storage and the rendered payload. These caps complement the
# component bounds the core validator already applies.
MAX_CALLBACK_CONTENT_LENGTH = 2000
MAX_CALLBACK_TITLE_LENGTH = 256
MAX_CALLBACK_COMPLEX_JSON_LENGTH = 8192
MAX_CALLBACK_EMBEDS = 10
MAX_CALLBACK_ATTACHMENTS = 10
MAX_CALLBACK_CHOICES = 25
MAX_CALLBACK_DATA_LENGTH = 64 * 1024

# The per-field ceilings above are checked inside the handler, but a FastAPI
# body parameter makes the framework call ``request.json()`` and build the
# whole ``Dict[str, Any]`` graph BEFORE that handler runs. Bound the raw bytes
# in a dependency so an anonymous caller cannot force a multi-megabyte decode
# just to have it rejected as too large. The serialized ``data`` is capped at
# 64 KiB and the envelope (application_id/type) is tiny, leaving ample room.
_MAX_INTERACTION_CALLBACK_BODY_BYTES = 128 * 1024


async def _cap_interaction_callback_body(request: Request) -> None:
    """Reject an oversized interaction callback before FastAPI decodes it."""
    await read_body_capped(request, _MAX_INTERACTION_CALLBACK_BODY_BYTES)


def _validate_interaction_callback_data(
    data: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Bound the free-form fields forwarded into an ``InteractionResponse``.

    ``components`` are validated separately by the core component validator;
    every other field in ``data`` is constrained here before it is serialized,
    encrypted and stored. ``ValueError`` is mapped to the handler's 400 by the
    existing ``except (TypeError, ValueError)`` branch.
    """
    if not data:
        return {}
    if not isinstance(data, dict):
        raise ValueError("Invalid interaction callback data")

    content = data.get("content")
    if isinstance(content, str) and len(content) > MAX_CALLBACK_CONTENT_LENGTH:
        raise ValueError("content exceeds the allowed length")
    title = data.get("title")
    if isinstance(title, str) and len(title) > MAX_CALLBACK_TITLE_LENGTH:
        raise ValueError("title exceeds the allowed length")

    for key, limit in (
        ("embeds", MAX_CALLBACK_EMBEDS),
        ("attachments", MAX_CALLBACK_ATTACHMENTS),
        ("choices", MAX_CALLBACK_CHOICES),
    ):
        value = data.get(key)
        if value is not None:
            if not isinstance(value, list) or len(value) > limit:
                raise ValueError(f"{key} exceeds the allowed number of entries")

    for key in ("embeds", "attachments", "allowed_mentions"):
        value = data.get(key)
        if value is not None:
            try:
                encoded = json.dumps(value)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{key} is not serializable") from exc
            if len(encoded) > MAX_CALLBACK_COMPLEX_JSON_LENGTH:
                raise ValueError(f"{key} exceeds the allowed size")

    try:
        serialized = json.dumps(data)
    except (TypeError, ValueError) as exc:
        raise ValueError("callback data is not serializable") from exc
    if len(serialized) > MAX_CALLBACK_DATA_LENGTH:
        raise ValueError("callback data exceeds the allowed size")

    return data


def _interaction_rate_limit_key(client_ip: object) -> str:
    """Charge callback spam to the trusted client principal, not the token.

    ``POST /interactions/{token}/callback`` is anonymous: the interaction token
    is the only value the caller presents, and it is freely rotatable. A bucket
    keyed on its fingerprint (``sha256(token)``) let a caller mint a fresh
    30-request budget for every path string, so the callback cap never bound
    anonymous floods. The authoritative principal on this route is the trusted
    client address; hash only that, folding missing/unparseable sources into a
    shared bucket so a rotated source string cannot select a fresh budget
    either. The token is never written into the limiter keyspace.
    """
    principal = normalise_ip_address(client_ip) or "unknown"
    fingerprint = hashlib.sha256(
        f"applications:interaction-callback:{principal}".encode("utf-8")
    ).hexdigest()[:16]
    return f"applications:interaction-callback:ip:{principal}:fp:{fingerprint}"


# === Helper ===


def _application_to_response(app) -> ApplicationResponse:
    """Convert an Application model to response schema."""
    # Application model fields depend on the source
    # Support both dataclass and dict-like objects for safety
    if isinstance(app, dict):
        raw_bot_id = app.get("bot_id")
        return ApplicationResponse(
            id=SnowflakeID(app.get("id", 0)),
            owner_id=SnowflakeID(app.get("owner_id", 0)),
            name=app.get("name", ""),
            description=app.get("description"),
            icon_emoji=None,
            icon_url=app.get("icon_url"),
            bot_id=str(raw_bot_id) if raw_bot_id is not None else None,
            bot=raw_bot_id is not None,
            bot_public=app.get("bot_public", True),
            capabilities=None,
            allowed_scopes=list(app.get("allowed_scopes") or []),
            created_at=app.get("created_at", 0),
        )
    raw_bot_id = getattr(app, "bot_id", None)
    return ApplicationResponse(
        id=SnowflakeID(getattr(app, "id", 0)),
        owner_id=SnowflakeID(getattr(app, "owner_id", 0)),
        name=getattr(app, "name", ""),
        description=getattr(app, "description", None),
        icon_emoji=None,
        icon_url=getattr(app, "icon_url", None),
        bot_id=str(raw_bot_id) if raw_bot_id is not None else None,
        bot=raw_bot_id is not None,
        bot_public=getattr(app, "bot_public", True),
        capabilities=None,
        allowed_scopes=list(getattr(app, "allowed_scopes", None) or []),
        created_at=getattr(app, "created_at", 0),
    )


# === Endpoints ===


@router.get(
    "",
    response_model=List[ApplicationResponse],
    summary="List user's applications",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def list_applications(
    current_user: TokenInfo = Depends(get_current_user),
    limit: Annotated[int, Query(ge=1, le=MAX_APPLICATION_PAGE_SIZE)] = 50,
    offset: Annotated[int, Query(ge=0, le=MAX_APPLICATION_OFFSET)] = 0,
    name_filter: Annotated[
        Optional[str], Query(max_length=MAX_APPLICATION_FILTER_LENGTH)
    ] = None,
):
    """Get a bounded page of applications owned by the current user."""
    require_user_token(current_user)
    try:
        apps = applications.get_user_applications(
            current_user.user_id,
            limit=limit,
            offset=offset,
            name_filter=name_filter,
            # ApplicationResponse never exposes redirect URIs; skip decoding
            # that JSON for every row in the page.
            parse_redirect_uris=False,
        )
        return [_application_to_response(app) for app in apps]
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "",
    response_model=ApplicationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new application",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        400: {
            "model": ErrorResponse,
            "description": "Invalid application or quota reached",
        },
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_application(
    body: CreateApplicationRequest,
    current_user: TokenInfo = Depends(get_current_user),
):
    """Create a new application for the current user."""
    require_user_token(current_user)
    try:
        app = applications.create_application(
            owner_id=current_user.user_id,
            name=body.name,
            description=body.description,
            redirect_uris=body.redirect_uris,
            allowed_scopes=body.allowed_scopes,
            bot_public=body.bot_public,
            bot_require_code_grant=body.bot_require_code_grant,
        )
        return _application_to_response(app)
    except ApplicationLimitError:
        # Owner's application quota is full — a client-actionable outcome, not
        # a fault. The core message embeds the configured numeric quota and
        # current count; a static message keeps that internal detail out of
        # the response. Mirrors the 400 the sibling BotLimitError route uses.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Application limit reached"}},
        )
    except InvalidApplicationNameError:
        # Passed client-side validation but failed the core policy. Static
        # message: str(exc) can echo the validator's internal reason.
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Invalid application name"}},
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/{application_id}",
    response_model=ApplicationResponse,
    summary="Get application details",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Application not found"},
    },
)
async def get_application(
    application_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    """Get details of a specific application."""
    require_user_token(current_user)
    app_id = _parse_application_id(application_id)
    try:
        app = applications.get_application(
            application_id=app_id,
            user_id=current_user.user_id,
        )
        if not app:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"error": {"code": 404, "message": "Application not found"}},
            )
        return _application_to_response(app)
    except HTTPException:
        raise
    except ApplicationAccessDeniedError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": {
                    "code": 403,
                    "message": "You do not own this application",
                }
            },
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.put(
    "/{application_id}",
    response_model=ApplicationResponse,
    summary="Update an application",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Application not found"},
    },
)
async def update_application(
    application_id: str,
    body: UpdateApplicationRequest,
    current_user: TokenInfo = Depends(get_current_user),
):
    """Update an application's details."""
    require_user_token(current_user)
    app_id = _parse_application_id(application_id)
    try:
        app = applications.update_application(
            user_id=current_user.user_id,
            application_id=app_id,
            name=body.name,
            description=body.description,
            redirect_uris=body.redirect_uris,
            allowed_scopes=body.allowed_scopes,
            bot_public=body.bot_public,
            bot_require_code_grant=body.bot_require_code_grant,
        )
        return _application_to_response(app)
    except ApplicationNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except ApplicationAccessDeniedError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/{application_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an application",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Application not found"},
    },
)
async def delete_application(
    application_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    """Delete an application."""
    require_user_token(current_user)
    app_id = _parse_application_id(application_id)
    try:
        applications.delete_application(
            user_id=current_user.user_id,
            application_id=app_id,
        )
    except ApplicationNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except ApplicationAccessDeniedError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/{application_id}/bot",
    response_model=BotTokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a bot for an application",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Application not found"},
        409: {"model": ErrorResponse, "description": "Bot username already taken"},
        429: {"model": ErrorResponse, "description": "Bot limit exceeded"},
    },
)
async def create_bot(
    application_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    """Create a bot account for an application and return its token."""
    require_user_token(current_user)
    app_id = _parse_application_id(application_id)
    try:
        # If bot already exists, this will raise ApplicationAccessDeniedError
        # In that case, return success with a placeholder message
        result = applications.create_bot_for_application(
            user_id=current_user.user_id,
            application_id=app_id,
        )
        raw_bot_id = result.get("bot_id")
        return BotTokenResponse(
            token=result.get("token", ""),
            bot_id=str(raw_bot_id) if raw_bot_id is not None else None,
        )
    except ApplicationNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except ApplicationAccessDeniedError:
        # Bot already exists — indicate this so frontend can show proper message
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": {
                    "code": 400,
                    "message": "A bot already exists for this application. Use the settings page to manage it.",
                }
            },
        )
    except UserExistsError:
        # auth.create_bot rejects a duplicate bot username. Without this arm it
        # fell through to the generic 500 handler, so a client could not tell a
        # name collision from a server fault. Static message: str(exc) can carry
        # the requested (internal) bot name and must never reach the caller.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": {
                    "code": 409,
                    "message": "Bot username already taken",
                }
            },
        )
    except BotLimitExceededError:
        # The owner's bot quota is full — a client-actionable throttle, not a
        # fault. Static message keeps the configured limit out of the response.
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "error": {
                    "code": 429,
                    "message": "Bot limit exceeded",
                }
            },
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/{application_id}/regenerate-secret",
    response_model=dict,
    summary="Regenerate client secret",
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Invalid or expired token, or step-up authentication required",
        },
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Application not found"},
    },
)
async def regenerate_secret(
    application_id: str,
    current_user: TokenInfo = Depends(get_current_user),
    body: RegenerateSecretRequest | None = None,
):
    """Regenerate the client secret for an application.

    Requires a fresh current-password step-up (``confirm_password``): this
    rotation mints and returns a fresh bearer secret, so a stolen session
    alone must not be able to rotate it and exfiltrate the replacement.
    """
    require_user_token(current_user)
    app_id = _parse_application_id(application_id)
    # Step-up before any write: rotating hands the caller a working new
    # client secret and kills the old one (and every OAuth grant minted on
    # it). The optional body means older clients that post nothing receive
    # the uniform 401 step-up error rather than a 422. The value is never
    # logged.
    _require_user_reauth(
        current_user.user_id, getattr(body, "confirm_password", None)
    )
    try:
        result = applications.regenerate_client_secret(
            application_id=app_id,
            user_id=current_user.user_id,
        )
        return {"secret": result}
    except ApplicationNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except ApplicationAccessDeniedError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/interactions/{interaction_token}/callback",
    dependencies=[Depends(_cap_interaction_callback_body)],
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Respond to an interaction",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid response"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def respond_to_interaction(
    interaction_token: str,
    body: InteractionCallbackRequest,
    request: Request = MISSING_REQUEST,
):
    """Respond to an interaction with a callback."""
    try:
        # Resolve the trusted source before charging: a hostile or unparseable
        # header must collapse to the shared bucket, never grant an unlimited
        # path by skipping the spend.
        client_ip = None
        if request is not None:
            try:
                client_ip = get_client_ip(request)
            except Exception as exc:
                logger.debug(f"interaction callback IP resolution failed: {exc}")
                client_ip = None
        allowed, _remaining = check_rate_limit(
            _interaction_rate_limit_key(client_ip),
            _INTERACTION_CALLBACK_LIMIT,
            _INTERACTION_CALLBACK_WINDOW_SECONDS,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "error": {"code": 429, "message": "Too many interaction callbacks"}
                },
                headers={"Retry-After": str(_INTERACTION_CALLBACK_WINDOW_SECONDS)},
            )

        data = _validate_interaction_callback_data(body.data)
        response_kwargs = {
            key: value
            for key, value in data.items()
            if key
            in {
                "content",
                "embeds",
                "components",
                "flags",
                "tts",
                "allowed_mentions",
                "attachments",
                "choices",
                "custom_id",
                "title",
            }
        }
        response = InteractionResponse(
            response_type=InteractionResponseType(body.type),
            **response_kwargs,
        )
        applications.create_interaction_response(
            interaction_token=interaction_token,
            response=response,
            application_id=int(body.application_id),
        )
    except HTTPException:
        raise
    except InteractionNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": {"code": 404, "message": "Resource not found"}},
        )
    except InteractionExpiredError:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail={"error": {"code": 410, "message": "Resource is archived"}},
        )
    except InteractionAlreadyRespondedError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": {"code": 409, "message": "Resource already exists"}},
        )
    except InteractionValidationError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Invalid request"}},
        )
    except Exception:
        logger.exception("Unhandled error in applications API")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
