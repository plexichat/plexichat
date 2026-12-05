"""
Artifacts domain models.

Dataclasses mapping to the `artifacts` and `voice_calls` tables defined in
`schema.py`. They mirror the style of the messaging and voice modules: pure
data containers with Snowflake IDs, boolean columns stored as ints in the DB
but exposed as `bool`/`list`/`dict` on the model.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, List, Any

from src.core.base import SnowflakeID

#: An artifact payload's ``recording_file_ids`` is caller-editable and is
#: walked for per-item media work (delete/transcode) when the artifact is
#: purged. Bound that fan-out at the write boundary: a single request must
#: not be able to schedule an unbounded number of per-item media operations.
MAX_RECORDING_FILE_IDS = 100


class ArtifactType(Enum):
    """Kind of artifact persisted in the `artifacts` table."""

    VOICE_CALL = "voice_call"
    WHITEBOARD = "whiteboard"
    UPLOAD = "upload"
    FILE = "file"
    TRANSCRIPT = "transcript"
    FUTURE = "future"
    PLEXISCRIBE = "plexiscribe"
    PLEXISCRIPT = "plexiscript"
    SUM = "sum"

    @classmethod
    def _missing_(cls, value):
        """Keep missing types renderable as ``future``; reject unknown strings.

        A NULL / absent persisted type means "not yet classified" and maps to
        the explicit ``FUTURE`` member. A genuinely unknown *string* is schema
        drift or a programming bug: collapsing it silently to ``FUTURE``
        masked the divergence (the row was re-labelled as a type it never was
        and became unfilterable under its real value). Raising surfaces the
        drift; row loaders that must tolerate legacy junk catch this and fall
        back with a logged error (see ``row_to_artifact``).
        """
        if value is None:
            return cls.FUTURE
        raise ValueError(f"Unknown artifact type: {value!r}")


class ArtifactStatus(Enum):
    """Lifecycle state of an artifact."""

    LIVE = "live"
    COMPLETED = "completed"
    ARCHIVED = "archived"


@dataclass
class Artifact:
    """A first-class persistent record (call, whiteboard, upload, etc.)."""

    id: SnowflakeID
    conversation_id: Optional[SnowflakeID]
    channel_id: Optional[SnowflakeID]
    server_id: Optional[SnowflakeID]
    author_id: SnowflakeID
    artifact_type: ArtifactType
    title: str
    summary: Optional[str]
    status: ArtifactStatus
    recorded: bool
    has_transcript: bool
    payload: Dict[str, Any]
    created_at: int
    updated_at: int
    rev: int = 0
    retention_policy: Optional[Any] = None
    expires_at: Optional[int] = None
    license_feature: Optional[str] = None


@dataclass
class VoiceCall:
    """Call-specific metadata, typically linked to an `artifacts` row."""

    id: SnowflakeID
    conversation_id: Optional[SnowflakeID]
    channel_id: Optional[SnowflakeID]
    server_id: Optional[SnowflakeID]
    initiator_id: Optional[SnowflakeID]
    started_at: int
    created_at: int
    updated_at: int
    artifact_id: Optional[SnowflakeID] = None
    ended_at: Optional[int] = None
    duration_seconds: Optional[int] = None
    recorded: bool = False
    transcript_artifact_id: Optional[SnowflakeID] = None
    consented_participants: List[int] = field(default_factory=list)
    participant_count: int = 0
