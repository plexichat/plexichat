"""
Message schemas - Request/response models for message endpoints.
"""

from typing import Optional, List, Dict, Any, Literal
from pydantic import BaseModel, Field, ConfigDict, field_validator, model_validator

from .common import SNOWFLAKE_MAX, SnowflakeID, require_hex_digest
from .url_types import HttpUrl
from .reactions import ReactionResponse
from .polls import PollInlineCreateRequest, PollResponse, PollResultsResponse


def _parse_iso_bound(value: str):
    """Parse a date bound for ordering, or return ``None`` if it is not ISO."""
    from datetime import datetime

    try:
        normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


# Defence-in-depth: attachment metadata is attacker-controlled and echoed
# verbatim to every client that renders the message (and may surface in
# Content-Disposition headers downstream). Bound its length and reject C0
# control characters here so no handler further down has to trust it.
_MAX_FILENAME_LEN = 255
_MAX_CONTENT_TYPE_LEN = 255
_MAX_ATTACHMENT_URL_LEN = 2048
# A content hash is a fixed-width digest (SHA-256 is 64 hex chars). It is
# persisted verbatim as the attachment ``checksum`` (messages send.py) and used
# in hash/dedup lookups, so an unbounded, control-char-laden value must never
# reach storage or a query. 128 leaves room for other digest widths while still
# rejecting a multi-megabyte token that only fits inside the body cap.
_MAX_HASH_LEN = 128
# Attachment metadata is persisted inside msg_attachments.metadata as JSON
# and replayed to every client that renders the message. Pydantic builds it
# before the send route's token/channel gates run; cap the entry count here.
MAX_ATTACHMENT_METADATA_ENTRIES = 64


def _reject_control_chars(value: str, field_name: str) -> str:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{field_name} must not contain control characters")
    return value


class AttachmentRequest(BaseModel):
    """Attachment in message request."""

    model_config = ConfigDict(from_attributes=True)

    filename: str = Field(..., max_length=_MAX_FILENAME_LEN, description="File name")
    content_type: str = Field(
        ..., max_length=_MAX_CONTENT_TYPE_LEN, description="MIME type"
    )
    size: int = Field(..., ge=0, description="File size in bytes")
    url: HttpUrl = Field(
        ..., min_length=1, max_length=_MAX_ATTACHMENT_URL_LEN, description="File URL"
    )
    hash: Optional[str] = Field(
        None,
        max_length=_MAX_HASH_LEN,
        description="SHA-256 hash for content reporting",
    )
    metadata: Optional[Dict[str, Any]] = Field(
        None,
        max_length=MAX_ATTACHMENT_METADATA_ENTRIES,
        description="Attachment metadata",
    )

    @field_validator("filename", "content_type", "url")
    @classmethod
    def _no_control_chars(cls, value: str, info) -> str:
        return _reject_control_chars(value, info.field_name)

    @field_validator("hash")
    @classmethod
    def _hash_is_hex(cls, value: Optional[str], info) -> Optional[str]:
        """Require an anchored hex digest for the persisted attachment checksum.

        The neighbouring attachment fields only gate C0 controls, but this
        value is a machine-readable digest that is stored as the attachment
        checksum and used in hash/dedup lookups. A length cap and a control-char
        check still admit arbitrary markup/whitespace as a "hash"; require the
        canonical hex token instead. A plain SHA-256 digest is unaffected.
        """
        return require_hex_digest(value, info.field_name)


class MessageCreateRequest(BaseModel):
    """Message creation request."""

    model_config = ConfigDict(from_attributes=True)

    content: Optional[str] = Field(None, max_length=4000, description="Message content")
    reply_to_id: Optional[SnowflakeID] = Field(
        None, description="ID of message to reply to"
    )
    attachments: Optional[List[AttachmentRequest]] = Field(
        None, max_length=10, description="Message attachments"
    )
    embeds: Optional[List[Dict[str, Any]]] = Field(
        None, max_length=10, description="Rich embeds"
    )
    poll: Optional[PollInlineCreateRequest] = Field(
        None, description="Poll to attach to this message"
    )


class MessageUpdateRequest(BaseModel):
    """Message update request."""

    model_config = ConfigDict(from_attributes=True)

    content: str = Field(..., max_length=4000, description="New message content")
    expected_edited_at: Optional[int] = Field(
        None,
        description=(
            "Optional optimistic-concurrency token: the edited_at (or "
            "created-time fallback) revision the client last saw. When "
            "provided and stale the edit is rejected with 409. Omit to "
            "keep last-write-wins behaviour."
        ),
    )


class BulkDeleteRequest(BaseModel):
    """Bulk-delete messages request."""

    model_config = ConfigDict(from_attributes=True)

    message_ids: List[SnowflakeID] = Field(
        ..., description="Message IDs to delete", max_length=100
    )


class AttachmentResponse(BaseModel):
    """Attachment response."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="Attachment ID")
    filename: str = Field(..., description="File name")
    content_type: str = Field(..., description="MIME type")
    size: int = Field(..., description="File size in bytes")
    url: str = Field(..., description="File URL")
    hash: Optional[str] = Field(None, description="SHA-256 hash for content reporting")


class ReaderInfo(BaseModel):
    """Information about a user who read a message."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="User ID")
    username: str = Field(..., description="Username")
    avatar_url: Optional[str] = Field(None, description="Avatar URL")


class MessageResponse(BaseModel):
    """Message response."""

    model_config = ConfigDict(from_attributes=True)

    id: SnowflakeID = Field(..., description="Message ID")
    channel_id: SnowflakeID = Field(..., description="Channel ID")
    author_id: SnowflakeID = Field(..., description="Author user ID")
    content: Optional[str] = Field(None, description="Message content")
    created_at: int = Field(..., description="Creation timestamp")
    edited_at: Optional[int] = Field(None, description="Edit timestamp")
    deleted: bool = Field(
        False,
        description="Whether the message was deleted (renders a 'Message deleted by user' tombstone)",
    )
    reply_to_id: Optional[SnowflakeID] = Field(
        None, description="Reply target message ID"
    )
    attachments: List[AttachmentResponse] = Field(
        default_factory=list, description="Attachments"
    )
    embeds: List[Dict[str, Any]] = Field(
        default_factory=list, description="Rich embeds"
    )
    pinned: bool = Field(False, description="Pinned status")
    status: Optional[str] = Field(
        None, description="Status for the current user (sent, delivered, read)"
    )
    delivery_count: int = Field(
        0, description="Number of users who received the message"
    )
    read_count: int = Field(0, description="Number of users who read the message")
    read: bool = Field(
        False, description="Whether the current user has read this message"
    )
    read_by: List[ReaderInfo] = Field(
        default_factory=list, description="List of users who have read the message"
    )
    author_username: Optional[str] = Field(None, description="Author's username")
    author_avatar_url: Optional[str] = Field(None, description="Author's avatar URL")
    author_badges: List[str] = Field(
        default_factory=list, description="Author's profile badges"
    )
    mentions: List[str] = Field(
        default_factory=list,
        description="IDs of users @mentioned in the message content",
    )
    reactions: List[ReactionResponse] = Field(
        default_factory=list, description="Message reactions"
    )
    metadata: Optional[Dict[str, Any]] = Field(
        None, description="Additional message metadata"
    )
    poll: Optional[PollResponse] = Field(None, description="Attached poll details")
    poll_results: Optional[PollResultsResponse] = Field(
        None, description="Current poll results and user voting status"
    )


class MessagingSettingsResponse(BaseModel):
    """User messaging settings response."""

    model_config = ConfigDict(from_attributes=True)

    user_id: SnowflakeID = Field(..., description="User ID")
    read_receipts_enabled: bool = Field(
        True, description="Whether to send read receipts"
    )
    typing_indicators_enabled: bool = Field(
        True, description="Whether to show typing indicators"
    )
    compact_messages_enabled: bool = Field(
        True, description="Whether to group consecutive messages from the same person"
    )
    allow_dms_from: str = Field(
        "everyone", description="Who can send DMs (everyone, friends, none)"
    )
    auto_create_dms: bool = Field(
        True, description="Whether to automatically create DM conversations"
    )
    max_message_length: Optional[int] = Field(
        None, description="Maximum message length (None = global default)"
    )
    max_attachment_size: Optional[int] = Field(
        None, description="Maximum attachment size (None = global default)"
    )
    max_attachments_per_message: Optional[int] = Field(
        None, description="Maximum attachments per message (None = global default)"
    )


class MessagingSettingsUpdateRequest(BaseModel):
    """User messaging settings update request."""

    model_config = ConfigDict(from_attributes=True)

    read_receipts_enabled: Optional[bool] = Field(
        None, description="Whether to send read receipts"
    )
    typing_indicators_enabled: Optional[bool] = Field(
        None, description="Whether to show typing indicators"
    )
    compact_messages_enabled: Optional[bool] = Field(
        None, description="Whether to group consecutive messages from the same person"
    )
    allow_dms_from: Optional[Literal["everyone", "friends", "none"]] = Field(
        None, description="Who can send DMs (everyone, friends, none)"
    )
    auto_create_dms: Optional[bool] = Field(
        None, description="Whether to automatically create DM conversations"
    )
    max_message_length: Optional[int] = Field(
        None,
        ge=0,
        le=SNOWFLAKE_MAX,
        description="Maximum message length",
    )
    max_attachment_size: Optional[int] = Field(
        None,
        ge=0,
        le=SNOWFLAKE_MAX,
        description="Maximum attachment size",
    )
    max_attachments_per_message: Optional[int] = Field(
        None,
        ge=0,
        le=SNOWFLAKE_MAX,
        description="Maximum attachments per message",
    )


class UnreadCountResponse(BaseModel):
    """Unread message count response."""

    model_config = ConfigDict(from_attributes=True)

    channel_id: SnowflakeID = Field(..., description="Channel ID")
    unread_count: int = Field(..., description="Number of unread messages")


class AllUnreadCountsResponse(BaseModel):
    """All unread message counts response."""

    model_config = ConfigDict(from_attributes=True)

    unread_counts: Dict[str, int] = Field(
        ..., description="Map of channel IDs to unread counts"
    )


class AckResponse(BaseModel):
    """Message acknowledgement response."""

    model_config = ConfigDict(from_attributes=True)

    success: bool = Field(True, description="Whether operation was successful")
    messages_marked: int = Field(..., description="Number of messages marked as read")


class LastReadResponse(BaseModel):
    """Last read message position response."""

    model_config = ConfigDict(from_attributes=True)

    channel_id: SnowflakeID = Field(..., description="Channel ID")
    last_read_message_id: Optional[SnowflakeID] = Field(
        None, description="ID of the last read message"
    )
    last_read_at: Optional[int] = Field(None, description="Timestamp of last read")


class MarkUnreadRequest(BaseModel):
    """Mark unread request."""

    model_config = ConfigDict(from_attributes=True)

    message_id: Optional[SnowflakeID] = Field(
        None, description="Mark as unread from this message onwards"
    )


class MarkUnreadResponse(BaseModel):
    """Mark unread response."""

    model_config = ConfigDict(from_attributes=True)

    success: bool = Field(True, description="Whether operation was successful")
    unread_count: int = Field(..., description="New unread count")


class TranscriptExportRequest(BaseModel):
    """Transcript export request."""

    model_config = ConfigDict(from_attributes=True)

    format: Literal["json", "csv", "txt", "html"] = Field(
        "json",
        description="Export format: json, csv, txt, html",
    )
    from_date: Optional[str] = Field(None, description="Start date (ISO 8601)")
    to_date: Optional[str] = Field(None, description="End date (ISO 8601)")
    timezone: str = Field("UTC", description="Timezone for dates")

    @model_validator(mode="after")
    def _date_window_is_ordered(self) -> "TranscriptExportRequest":
        """Reject an end bound that precedes the start bound.

        Each field is a free-form ISO 8601 string (the route applies the
        timezone), so a request could otherwise ask for ``from=2024-06-01`` and
        ``to=2024-01-01`` -- a window the export service reads as empty, which
        silently exports nothing instead of refusing a contradiction.
        """
        if self.from_date and self.to_date:
            start = _parse_iso_bound(self.from_date)
            end = _parse_iso_bound(self.to_date)
            if start is not None and end is not None:
                if start > end:
                    raise ValueError("to_date must not be earlier than from_date")
            elif self.from_date > self.to_date:
                # Unparseable strings: a deterministic lexical check is better
                # than accepting an obviously inverted ISO window.
                raise ValueError("to_date must not be earlier than from_date")
        return self


class TranscriptExportResponse(BaseModel):
    """Transcript export response."""

    model_config = ConfigDict(from_attributes=True)

    export_id: str = Field(..., description="Export ID")
    status: str = Field(
        "pending", description="Export status: pending, generating, ready, failed"
    )
    message_count: int = Field(0, description="Number of messages exported")
    file_url: Optional[str] = Field(
        None, description="Download URL for the export file"
    )
    expires_at: Optional[int] = Field(None, description="When the download expires")
    error: Optional[str] = Field(None, description="Error message if failed")


class TranscriptExportStatusResponse(BaseModel):
    """Transcript export status response."""

    model_config = ConfigDict(from_attributes=True)

    export_id: str = Field(..., description="Export ID")
    status: str = Field(..., description="Export status")
    message_count: int = Field(0, description="Number of messages exported")
    file_url: Optional[str] = Field(None, description="Download URL")
    expires_at: Optional[int] = Field(None, description="Expiry timestamp")
    error: Optional[str] = Field(None, description="Error message if failed")


class BulkReadResponse(BaseModel):
    """Bulk read response."""

    model_config = ConfigDict(from_attributes=True)

    success: bool = Field(True, description="Whether operation was successful")
    channels_marked: int = Field(..., description="Number of channels marked as read")
