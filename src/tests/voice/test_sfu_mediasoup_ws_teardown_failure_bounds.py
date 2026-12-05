"""Regression: mediasoup-ws teardown diagnostics are hard-bounded."""

from unittest.mock import AsyncMock

import pytest

from src.core.voice.signaling.sfu.mediasoup_ws import MediasoupWSAdapter
from src.core.voice.signaling.sfu.mediasoup_ws.recording import (
    MAX_RETAINED_TEARDOWN_FAILURES,
)


def _adapter_with_recordings(tmp_path, room_ids):
    adapter = MediasoupWSAdapter.__new__(MediasoupWSAdapter)
    adapter._connections = {}
    adapter._rooms = {}
    adapter._message_handlers = {}
    adapter._receiver_tasks = {}
    adapter._recording_teardown_failures = {}
    adapter._recordings = {
        rid: {
            "recording_id": f"rec-{rid}",
            "output_dir": str(tmp_path),
            "consumer_ids": [],
            "transport_id": None,
            "recorder_peer_id": None,
            "file_count": 0,
        }
        for rid in room_ids
    }
    return adapter


@pytest.mark.asyncio
async def test_teardown_failure_registry_is_hard_bounded(tmp_path):
    room_ids = [f"room-{i}" for i in range(MAX_RETAINED_TEARDOWN_FAILURES + 40)]
    adapter = _adapter_with_recordings(tmp_path, room_ids)
    adapter.stop_recording = AsyncMock(side_effect=RuntimeError("teardown failed"))

    await adapter.close()

    failures = adapter._recording_teardown_failures
    assert len(failures) == MAX_RETAINED_TEARDOWN_FAILURES
    assert room_ids[-1] in failures
    assert room_ids[0] not in failures


@pytest.mark.asyncio
async def test_repeated_failure_for_one_room_does_not_grow_registry(tmp_path):
    adapter = _adapter_with_recordings(tmp_path, ["room-same"])
    reason = ""
    for i in range(MAX_RETAINED_TEARDOWN_FAILURES + 50):
        adapter._recordings = {
            "room-same": {
                "recording_id": "rec-room-same",
                "output_dir": str(tmp_path),
                "consumer_ids": [],
                "transport_id": None,
                "recorder_peer_id": None,
                "file_count": 0,
            }
        }
        reason = f"reason-{i}"
        adapter._record_recording_teardown_failure("room-same", reason)

    failures = adapter._recording_teardown_failures
    assert len(failures) == 1
    assert failures["room-same"]["reason"] == reason
