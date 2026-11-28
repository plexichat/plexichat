"""
Event models - Dataclasses for all event types.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
import threading
import time

from src.core.base import SnowflakeID
from .types import EventType


class _MonotonicWallClockMs:
    """Wall-clock milliseconds that never regress inside one process.

    ``Event.timestamp`` doubles as the cross-worker ordering stamp: a receiving
    worker drops an event whose stamp predates the newest one it applied for the
    same resource. A wall clock that steps backwards (NTP correction, VM resume)
    would give a logically newer local event a smaller stamp and have it dropped
    as stale. Clamp to the high-water mark so publication order is monotonic
    while staying on the wall-clock scale shared by every worker in the cluster.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last = 0

    def __call__(self) -> int:
        # Resolve the clock at call time so it stays patchable in tests.
        now = int(time.time() * 1000)
        with self._lock:
            if now > self._last:
                self._last = now
            return self._last


_event_clock = _MonotonicWallClockMs()


def _event_timestamp() -> int:
    """Monotonic publication stamp in milliseconds (wall-clock scale)."""
    return _event_clock()


@dataclass
class Event:
    """Base event class."""

    event_type: EventType
    data: Dict[str, Any]
    timestamp: int = field(default_factory=_event_timestamp)
    server_id: Optional[SnowflakeID] = None
    channel_id: Optional[SnowflakeID] = None
    user_id: Optional[SnowflakeID] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert event to dictionary for JSON serialization."""
        return {
            "t": self.event_type.value,
            "d": self.data,
        }


@dataclass
class ReadyEvent(Event):
    """Ready event sent after successful identify."""

    session_id: str = ""
    user: Optional[Dict[str, Any]] = None
    guilds: List[Dict[str, Any]] = field(default_factory=list)
    resume_gateway_url: str = ""

    def __post_init__(self):
        self.event_type = EventType.READY
        # Copy (never alias): the constructor may receive the caller's
        # containers, and ``data``/fields must stay independent so a
        # later mutation of one cannot corrupt the other.
        self.user = dict(self.user) if self.user is not None else None
        self.guilds = list(self.guilds)
        self.data = {
            "v": 10,
            "user": dict(self.user) if self.user is not None else {},
            "guilds": list(self.guilds),
            "session_id": self.session_id,
            "resume_gateway_url": self.resume_gateway_url,
        }


@dataclass
class MessageEvent(Event):
    """Message-related events."""

    message_id: SnowflakeID = 0
    content: Optional[str] = None
    author: Optional[Dict[str, Any]] = None
    attachments: List[Dict[str, Any]] = field(default_factory=list)
    embeds: List[Dict[str, Any]] = field(default_factory=list)
    mentions: List[Dict[str, Any]] = field(default_factory=list)
    pinned: bool = False
    edited_timestamp: Optional[int] = None


@dataclass
class PresenceEvent(Event):
    """Presence update event."""

    status: str = "offline"
    activities: List[Dict[str, Any]] = field(default_factory=list)
    client_status: Optional[Dict[str, str]] = None

    def __post_init__(self):
        self.event_type = EventType.PRESENCE_UPDATE


@dataclass
class TypingEvent(Event):
    """Typing start event."""

    def __post_init__(self):
        self.event_type = EventType.TYPING_START


@dataclass
class ChannelEvent(Event):
    """Channel-related events."""

    name: Optional[str] = None
    channel_type: int = 0
    position: int = 0
    topic: Optional[str] = None
    nsfw: bool = False
    parent_id: Optional[SnowflakeID] = None


@dataclass
class GuildEvent(Event):
    """Guild/server-related events."""

    name: Optional[str] = None
    icon: Optional[str] = None
    owner_id: Optional[SnowflakeID] = None
    member_count: int = 0
    channels: List[Dict[str, Any]] = field(default_factory=list)
    roles: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class GuildMemberEvent(Event):
    """Guild member events."""

    member_user_id: int = 0
    nick: Optional[str] = None
    roles: List[int] = field(default_factory=list)
    joined_at: Optional[int] = None


@dataclass
class VoiceStateEvent(Event):
    """Voice state update event."""

    voice_channel_id: Optional[int] = None
    self_mute: bool = False
    self_deaf: bool = False
    mute: bool = False
    deaf: bool = False

    def __post_init__(self):
        self.event_type = EventType.VOICE_STATE_UPDATE


@dataclass
class ReactionEvent(Event):
    """Reaction events."""

    message_id: int = 0
    emoji: Optional[Dict[str, Any]] = None
    member: Optional[Dict[str, Any]] = None
