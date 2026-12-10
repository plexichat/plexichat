"""
User schemas - Request/response models for user endpoints.
"""

from typing import List, Optional
from pydantic import BaseModel, Field, ConfigDict, field_validator
from .auth import MAX_PASSWORD_INPUT_LENGTH
from .policy_types import UIText
from .url_types import HttpUrl, validate_http_url

from .common import SnowflakeID
from src.core.security.hardening import HardeningViolation, reject_control_characters

#: Must stay in sync with ``ProfileManager.MAX_SOCIAL_LINKS`` and the profile
#: route's ``MAX_SOCIAL_LINKS``: accepting more here only defers the rejection
#: to the storage layer and advertises a limit the API cannot honour.
MAX_SOCIAL_LINKS = 10

#: Cap for a private note about another user. Matches the 10,000-character
#: limit already enforced by ``UserNotesService``
#: (``src/core/auth/services/user_notes.py``) so the API schema and the
#: storage service can never disagree about what will be accepted.
MAX_PRIVATE_USER_NOTE_LENGTH = 10000


class UserUpdateRequest(BaseModel):
    """User update request.

    ``username``/``email``/``password`` are account credentials handled by the
    auth module; the profile fields below are forwarded to the profile manager
    so PATCH /users/@me can update them (empty string clears a field).
    """

    model_config = ConfigDict(from_attributes=True)

    username: Optional[UIText] = Field(
        None, min_length=3, max_length=32, description="New username"
    )
    email: Optional[str] = Field(None, max_length=254, description="New email")
    avatar_url: Optional[str] = Field(
        None,
        max_length=2048,
        description=(
            "Avatar URL. Must reference the user's uploaded avatar "
            "(/api/v1/avatars/users/{user_id}); arbitrary URLs are rejected."
        ),
    )
    # Empty string is the client's "no change" signal in PATCH /users/@me, so
    # only the upper bound is enforced here.
    password: Optional[str] = Field(
        None,
        max_length=MAX_PASSWORD_INPUT_LENGTH,
        description="New password",
    )
    current_password: Optional[str] = Field(
        None,
        max_length=MAX_PASSWORD_INPUT_LENGTH,
        description="Current password (required for password change)",
    )
    bio: Optional[str] = Field(
        None, max_length=1000, description="Profile bio (empty string clears)"
    )
    pronouns: Optional[str] = Field(
        None, max_length=40, description="Pronouns (empty string clears)"
    )
    location: Optional[str] = Field(
        None, max_length=100, description="Location (empty string clears)"
    )
    timezone: Optional[str] = Field(
        None, max_length=64, description="Timezone (empty string clears)"
    )
    # No pattern/max_length here on purpose: the manager owns the strict
    # #RRGGBB check so a refusal surfaces as the route's 400, not a 422.
    accent_color: Optional[str] = Field(
        None,
        description="Profile accent color (#RRGGBB; empty string clears)",
    )
    banner_url: Optional[HttpUrl] = Field(
        None, max_length=2048, description="Banner image URL (empty string clears)"
    )

    social_links: Optional[List[dict]] = Field(
        None,
        max_length=MAX_SOCIAL_LINKS,
        description="Social link objects (empty list clears all)",
    )

    @field_validator("accent_color")
    @classmethod
    def _accent_color(cls, value: Optional[str]) -> Optional[str]:
        # Control-character gate only; the #RRGGBB shape check lives in the
        # profile manager so both update routes answer 400 for a bad value.
        if value is None:
            return value
        try:
            return reject_control_characters(value, "accent_color")
        except HardeningViolation as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("social_links")
    @classmethod
    def _social_links(cls, value: Optional[List[dict]]) -> Optional[List[dict]]:
        if value is None:
            return value

        for link in value:
            if not isinstance(link, dict):
                raise ValueError("social_links must be objects")
            url = link.get("url")
            if not isinstance(url, str):
                raise ValueError("social link url must be a string")
            validate_http_url(url, "social link url")
            platform = link.get("platform", "")
            if not isinstance(platform, str) or len(platform) > 32:
                raise ValueError(
                    "social link platform must be a string of at most 32 characters"
                )
        return value


class UserDeletionRequest(BaseModel):
    """Account deletion request."""

    model_config = ConfigDict(from_attributes=True)

    password: str = Field(
        ...,
        min_length=1,
        max_length=MAX_PASSWORD_INPUT_LENGTH,
        description="Current password for verification",
    )
    code: Optional[str] = Field(None, description="2FA code (required if enabled)")


class UserPublicResponse(BaseModel):
    """Public user information response."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="User ID")
    username: str = Field(..., description="Username")
    avatar_url: Optional[str] = Field(None, description="Avatar URL")
    created_at: int = Field(..., description="Account creation timestamp")
    badges: list[str] = Field(default_factory=list, description="User profile badges")


class PrivateUserNoteUpdate(BaseModel):
    """Request to create or replace the caller's private note about a user."""

    model_config = ConfigDict(from_attributes=True)

    note: str = Field(
        ...,
        min_length=1,
        max_length=MAX_PRIVATE_USER_NOTE_LENGTH,
        description=(
            "Private note text (1-10000 characters), visible only to the "
            "author. Whitespace-only values are rejected by the service."
        ),
    )

    @field_validator("note")
    @classmethod
    def _note(cls, value: str) -> str:
        # Control-character gate only: a note is free text and legitimately
        # contains apostrophes and quotes, which the ui_text policy rejects.
        try:
            return reject_control_characters(value, "note")
        except HardeningViolation as exc:
            raise ValueError(str(exc)) from exc


class PrivateUserNoteResponse(BaseModel):
    """The caller's private note about a user.

    ``note`` is ``None`` (and ``id``/timestamps are ``None``) when the
    caller has no note about the target. This shape is only ever returned
    by the owner-scoped ``/{user_id}/note`` endpoints; it is deliberately
    absent from the public profile/member/search payloads so a note can
    never be disclosed to its target or to anyone else.
    """

    model_config = ConfigDict(from_attributes=True)

    id: Optional[SnowflakeID] = Field(None, description="Note ID")
    target_user_id: SnowflakeID = Field(..., description="User the note is about")
    note: Optional[str] = Field(None, description="Note text, or null when unset")
    created_at: Optional[int] = Field(None, description="Creation timestamp (ms)")
    updated_at: Optional[int] = Field(None, description="Last-update timestamp (ms)")


class UserAvatarResponse(BaseModel):
    """User avatar upload response."""

    model_config = ConfigDict(from_attributes=True)

    success: bool = Field(..., description="Whether the upload was successful")
    avatar_url: str = Field(..., description="The URL of the uploaded avatar")
    width: int = Field(..., description="Avatar width in pixels")
    height: int = Field(..., description="Avatar height in pixels")
    size: int = Field(..., description="Avatar file size in bytes")
    animated: bool = Field(False, description="Whether the avatar is animated")
