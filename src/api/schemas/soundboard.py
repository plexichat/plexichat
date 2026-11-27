"""
Soundboard schemas - Pydantic models for soundboard endpoints.
"""

from typing import Optional
from typing_extensions import Annotated
from pydantic import BaseModel, Field, ConfigDict, BeforeValidator, field_validator
from src.core.telemetry.scrubbing import redact_secrets
from .policy_types import UIText
from .common import SnowflakeID


def _to_str(v):
    return str(v) if v is not None else v


class SoundResponse(BaseModel):
    """Soundboard sound response model."""

    model_config = ConfigDict(from_attributes=True)

    id: Annotated[str, BeforeValidator(_to_str)] = Field(..., description="Sound ID")
    server_id: Annotated[str, BeforeValidator(_to_str)] = Field(
        ..., description="Server ID"
    )
    name: str = Field(..., description="Sound name")
    format: str = Field(..., description="Sound format (mp3, ogg)")
    emoji: Optional[str] = Field(None, description="Related unicode emoji")
    url: str = Field(..., description="Sound file URL")
    size: int = Field(..., description="File size in bytes")
    duration_seconds: float = Field(..., description="Sound duration in seconds")
    volume: float = Field(1.0, description="Default volume (0.0-1.0)")
    cooldown_seconds: int = Field(
        0, description="Explicit per-sound cooldown (0 = use server default)"
    )
    created_by: Annotated[str, BeforeValidator(_to_str)] = Field(
        ..., description="Creator user ID"
    )
    created_at: int = Field(..., description="Creation timestamp")
    usage_count: int = Field(0, description="Total play count")

    # Read-time scrub: names and related emoji are stored free text rendered to
    # every server member through the sound library, single-sound and playback
    # reads. Write-time UIText guards only reject UI metacharacters and control
    # characters, so a legacy row carrying a pasted credential would otherwise
    # be echoed verbatim on every read.
    @field_validator("name", "emoji", mode="after")
    @classmethod
    def _scrub_stored_text(cls, value):
        return redact_secrets(value) if value is not None else value


class SoundUpdateRequest(BaseModel):
    """Editable sound metadata.

    ``emoji`` is echoed to every server member through the soundboard picker,
    exactly like ``name``. The upload route rejects HTML metacharacters and
    control characters in it (stored-XSS defence), but the PATCH route used to
    accept a bare ``str`` here, so a crafted value could be persisted through
    the update endpoint and bypass that sanitisation. Bind it to the same
    ``UIText`` policy as ``name`` at the request boundary.
    """

    name: Optional[UIText] = Field(None, min_length=1, max_length=64)
    emoji: Optional[UIText] = Field(None, max_length=32)
    volume: Optional[float] = Field(None, ge=0.0, le=1.0)
    cooldown: Optional[int] = Field(None, ge=0)


class SoundPermissionRequest(BaseModel):
    """Role permission entry for a sound."""

    can_use: bool = Field(..., description="Whether the role may play the sound")


class SoundPlayRequest(BaseModel):
    """Playback trigger payload."""

    channel_id: SnowflakeID = Field(..., description="Voice channel ID")
    volume: Optional[float] = Field(None, ge=0.0, le=1.0)


class SoundPermissionResponse(BaseModel):
    """Result of setting a role permission entry."""

    id: Annotated[str, BeforeValidator(_to_str)] = Field(..., description="Entry ID")
    sound_id: Annotated[str, BeforeValidator(_to_str)] = Field(..., description="Sound")
    role_id: Annotated[str, BeforeValidator(_to_str)] = Field(..., description="Role")
    can_use: bool = Field(..., description="Allow/deny flag")


class SoundPlaybackResponse(BaseModel):
    """Playback acknowledgement."""

    sound: SoundResponse = Field(..., description="Played sound")
    user_id: Annotated[str, BeforeValidator(_to_str)] = Field(
        ..., description="Playing user"
    )
    channel_id: Annotated[str, BeforeValidator(_to_str)] = Field(
        ..., description="Voice channel"
    )
    timestamp: int = Field(..., description="Playback timestamp")
