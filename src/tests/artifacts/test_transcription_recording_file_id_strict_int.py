"""Strict-int gate for user-controlled recording media ids in the transcription worker.

Artifact payloads are user-editable. ``recording_file_id`` / ``recording_file_ids``
therefore cross a trust boundary when the background transcription job turns them
into media DB lookups. Bare ``int()`` launders coercible values into genuine ids
(``True``->1, ``1.9``->1, ``"1_0"``->10, unicode digits, negatives, oversized)
that reach those lookups, enabling cross-row reads. These tests pin the gate.
"""

import os
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from src.core.artifacts.transcription import worker as transcription_worker
from src.core.artifacts.transcription.worker import (
    _recording_segment_file_ids,
    _resolve_recording_ref,
)


class _RecordingMedia:
    """Fake media boundary recording the exact id used for the DB lookup."""

    def __init__(self):
        self.lookups = []

    def get_file_data(self, file_id):
        self.lookups.append(file_id)
        return (b"audio-bytes", "audio/webm")

    def get_file_stream(self, file_id):
        self.lookups.append(file_id)
        raise RuntimeError("no stream available")

    def sign_url(self, file_id):
        self.lookups.append(file_id)
        return SimpleNamespace(url="/api/v1/media/attachments/recording.webm")


# Values bare int() accepts but a strict snowflake gate must reject, with the
# id that the laundering would otherwise hand to the media DB lookup.
_COERCIBLE_IDS = [
    (True, 1),  # bool -> 1
    (1.9, 1),  # non-integral float truncates -> 1
    ("1_0", 10),  # underscore string -> 10 (a different row)
    ("٤٢", 42),  # unicode decimal digits -> 42
    (-5, -5),  # negative id
    (2**70, 2**70),  # oversized id
]


@pytest.mark.parametrize("coerced_id,laundered", _COERCIBLE_IDS)
def test_resolve_recording_ref_rejects_coerced_file_id(coerced_id, laundered):
    media = _RecordingMedia()
    payload = {
        "recording_ref": "/api/v1/media/attachments/recording.webm",
        "recording_file_id": coerced_id,
    }
    temporary = None
    try:
        with patch("src.api.get_media", return_value=media):
            ref, temporary = _resolve_recording_ref(
                payload, db=Mock(), provider_name="local_whisper"
            )
    finally:
        if temporary and os.path.isfile(temporary):
            os.unlink(temporary)

    assert media.lookups == [], (
        f"coerced recording_file_id {coerced_id!r} reached the media DB lookup "
        f"as {laundered!r}"
    )
    assert ref is None
    assert temporary is None


@pytest.mark.parametrize("coerced_id,laundered", _COERCIBLE_IDS)
def test_resolve_azure_recording_ref_rejects_coerced_file_id(
    monkeypatch, coerced_id, laundered
):
    monkeypatch.setenv("PLEXICHAT_PUBLIC_SERVER_URL", "https://chat.example.test")
    media = _RecordingMedia()
    payload = {
        "recording_ref": "/api/v1/media/attachments/recording.webm",
        "recording_file_id": coerced_id,
    }
    with patch("src.api.get_media", return_value=media):
        resolved = transcription_worker._resolve_azure_recording_ref(payload)

    assert media.lookups == [], (
        f"coerced recording_file_id {coerced_id!r} reached sign_url lookup "
        f"as {laundered!r}"
    )
    assert resolved is None


def test_recording_segment_file_ids_rejects_coerced_ids():
    raw_ids = [value for value, _ in _COERCIBLE_IDS]
    assert _recording_segment_file_ids({"recording_file_ids": raw_ids}) == []
