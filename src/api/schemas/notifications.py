"""
Notifications API schemas.
"""

from typing import List, Optional
from pydantic import BaseModel, Field, ConfigDict, model_validator


class NotificationInfo(BaseModel):
    """Notification information."""

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Notification ID")
    type: str = Field(..., description="Notification type")
    title: str = Field(..., description="Notification title")
    content: str = Field(..., description="Notification content")
    content_preview: Optional[str] = Field(None, description="Short preview of content")
    read: bool = Field(False, description="Whether notification has been read")
    created_at: int = Field(..., description="Creation timestamp (Unix)")
    link: Optional[str] = Field(
        None, description="Optional link associated with notification"
    )
    sender_id: Optional[str] = Field(
        None, description="ID of user who triggered notification"
    )


class NotificationsResponse(BaseModel):
    """Response for user notifications."""

    model_config = ConfigDict(from_attributes=True)

    notifications: List[NotificationInfo] = Field(
        ..., description="List of notifications"
    )
    unread_count: int = Field(..., description="Number of unread notifications")
    total_unread: Optional[int] = Field(
        None,
        description=(
            "Exact count of ALL unread notification rows for the user, "
            "independent of the returned page size. Clients should prefer "
            "this over deriving a badge from the (possibly truncated) page. "
            "Older clients that ignore the field are unaffected."
        ),
    )


#: Closed set of per-channel mute durations, in minutes. ``0`` means
#: "until unmuted" (indefinite); every other value is a fixed window.
#: Anything outside this tuple is rejected rather than stored, so a
#: client cannot mint an arbitrary expiry (e.g. a far-future timestamp
#: that would silence a channel forever under a timed-mute label).
ALLOWED_CHANNEL_MUTE_DURATIONS_MINUTES = (0, 15, 60, 480, 1440)


class ChannelMuteRequest(BaseModel):
    """Set or clear a per-channel notification mute override."""

    model_config = ConfigDict(extra="forbid")

    muted: bool = Field(..., description="Whether the channel is muted for the caller")
    duration_minutes: Optional[int] = Field(
        None,
        description=(
            "Mute duration in minutes from the closed set "
            "0 (until unmuted), 15, 60, 480, 1440. "
            "Omitted/null while muted means until unmuted. "
            "Must be omitted/null (or 0) while unmuting."
        ),
    )

    @model_validator(mode="after")
    def _validate_duration(self):
        duration = self.duration_minutes
        if self.muted:
            if duration is None:
                self.duration_minutes = 0
                return self
            if duration not in ALLOWED_CHANNEL_MUTE_DURATIONS_MINUTES:
                raise ValueError(
                    "duration_minutes must be one of 0, 15, 60, 480, 1440"
                )
        elif duration not in (None, 0):
            raise ValueError(
                "duration_minutes must be omitted when muted is false"
            )
        return self


class ChannelNotificationOverrideResponse(BaseModel):
    """Effective per-channel notification mute state for the caller.

    ``muted`` is the resolved state right now: an expired timed mute
    reads as unmuted even though its row may still be stored.
    ``muted_until`` is the expiry in ms since epoch, or null both for an
    indefinite mute (distinguished by ``muted=True``) and for no mute.
    """

    model_config = ConfigDict(from_attributes=True)

    channel_id: str = Field(..., description="Channel ID")
    muted: bool = Field(..., description="Whether the channel is currently muted")
    muted_until: Optional[int] = Field(
        None,
        description="Mute expiry timestamp (ms since epoch), or null when indefinite/unmuted",
    )
    level: str = Field(..., description="Effective notification level")
