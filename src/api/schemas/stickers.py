"""
Sticker schemas - Pydantic models for sticker endpoints.
"""

from typing import Optional, List
from typing_extensions import Annotated
from pydantic import BaseModel, Field, ConfigDict, BeforeValidator, field_validator
from src.core.telemetry.scrubbing import redact_secrets


class StickerResponse(BaseModel):
    """Sticker response model."""

    model_config = ConfigDict(from_attributes=True)

    id: Annotated[str, BeforeValidator(lambda v: str(v) if v is not None else v)] = (
        Field(..., description="Sticker ID")
    )
    pack_id: Annotated[
        str, BeforeValidator(lambda v: str(v) if v is not None else v)
    ] = Field(..., description="Pack ID")
    name: str = Field(..., description="Sticker name")
    format: str = Field(..., description="Sticker format (png, apng, json)")
    description: Optional[str] = Field(None, description="Sticker description")
    tags: List[str] = Field(default_factory=list, description="Sticker tags")
    related_emoji: Optional[str] = Field(None, description="Related unicode emoji")
    url: str = Field(..., description="Sticker URL")
    size: int = Field(..., description="File size in bytes")
    width: Optional[int] = Field(None, description="Image width")
    height: Optional[int] = Field(None, description="Image height")
    available: bool = Field(True, description="Whether sticker is available")

    # Read-time scrub: sticker names/descriptions/tags are stored free text and
    # are rendered to every member through the server library, suggestion and
    # WebSocket-update reads. Write-time guards only reject UI metacharacters
    # and control characters, so a legacy row carrying a pasted credential
    # would otherwise be echoed verbatim on every read.
    @field_validator("name", "description", mode="after")
    @classmethod
    def _scrub_stored_text(cls, value):
        return redact_secrets(value) if value is not None else value

    @field_validator("tags", mode="after")
    @classmethod
    def _scrub_stored_tags(cls, value):
        return [redact_secrets(tag) for tag in value]


class StickerPackResponse(BaseModel):
    """Sticker pack response model."""

    model_config = ConfigDict(from_attributes=True)

    id: Annotated[str, BeforeValidator(lambda v: str(v) if v is not None else v)] = (
        Field(..., description="Pack ID")
    )
    name: str = Field(..., description="Pack name")
    description: Optional[str] = Field(None, description="Pack description")
    pack_type: str = Field(..., description="Pack type")
    server_id: Optional[
        Annotated[str, BeforeValidator(lambda v: str(v) if v is not None else v)]
    ] = Field(None, description="Server ID")
    sticker_count: int = Field(0, description="Number of stickers in pack")
    stickers: List[StickerResponse] = Field(
        default_factory=list, description="Stickers in this pack"
    )

    # Pack names/descriptions travel the same user-facing reads (server sticker
    # library and the GUILD_STICKERS_UPDATE payload).
    @field_validator("name", "description", mode="after")
    @classmethod
    def _scrub_stored_text(cls, value):
        return redact_secrets(value) if value is not None else value
