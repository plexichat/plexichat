"""Voice-recording artifacts must be private, not umask-derived.

``RecordingMixin.start_recording`` creates the recording output directory with
a plain ``os.makedirs`` and hands each destination path to ``MediaRecorder``,
which creates the ``.webm`` file with the process umask. Under the common
umask 022 that leaves a world-readable 0644 recording inside a 0755 directory,
exposing private voice audio -- a user's speech, a strong PII signal -- to
every local user on the host.

This test drives the real start-recording path under a known permissive umask.
The stub MediaRecorder deliberately mimics aiortc's behaviour of opening the
destination with a plain ``open(path, "wb")`` on ``start()``. The test asserts
the on-disk mode of both the recording file and the directory holding it, and
FAILS on the pre-fix code (0644 file / 0755 dir).
"""

import os
import stat
from pathlib import Path

import pytest

from src.core.voice.signaling.sfu import aiortc_adapter
from src.core.voice.signaling.sfu.aiortc_adapter import (
    AIORTC_AVAILABLE,
    AiortcAdapter,
)

pytestmark = [
    pytest.mark.security,
    pytest.mark.unit,
    pytest.mark.skipif(not AIORTC_AVAILABLE, reason="aiortc is not installed"),
    pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only"),
]


class _FakePC:
    """Minimal RTCPeerConnection stand-in: only ``on()`` is exercised here."""

    def __init__(self):
        self._handlers = {}

    def on(self, event, handler=None):
        if handler is None:

            def deco(fn):
                self._handlers[event] = fn
                return fn

            return deco
        self._handlers[event] = handler
        return handler

    async def close(self):
        return None


class _FakeTrack:
    kind = "audio"
    readyState = "live"


class _WritingRecorder:
    """Mimic aiortc.MediaRecorder: create the destination with plain ``wb``.

    A real MediaRecorder opens the file itself on ``start()`` using the process
    umask. Reproducing that here keeps the assertion non-vacuous: if the
    production code does not pre-create the file privately, the resulting mode
    is 0644 and the test fails.
    """

    def __init__(self, filepath):
        self.filepath = filepath
        self.added = []
        self.started = False

    def addTrack(self, track):
        self.added.append(track)

    async def start(self):
        self.started = True
        with open(self.filepath, "wb") as handle:
            handle.write(b"private-audio-frames")

    async def stop(self):
        return None


@pytest.mark.asyncio
async def test_voice_recording_artifacts_are_private_under_permissive_umask(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(aiortc_adapter, "RTCPeerConnection", _FakePC)
    monkeypatch.setattr(aiortc_adapter, "MediaRecorder", _WritingRecorder)

    out_dir = tmp_path / "recordings"  # does not exist yet: our code creates it
    old_umask = os.umask(0o022)
    try:
        adapter = AiortcAdapter()
        await adapter.join_room("room-priv", "peer-priv")
        peer = adapter._rooms["room-priv"]["peer-priv"]
        peer.incoming_audio_tracks.append(_FakeTrack())
        result = await adapter.start_recording("room-priv", str(out_dir))
    finally:
        os.umask(old_umask)

    # Non-vacuity: a real recording file was started and written.
    assert result["file_count"] == 1, "no audio track was recorded"
    files = list(Path(out_dir).glob("*.webm"))
    assert len(files) == 1, "start_recording did not create a recording file"
    recording = files[0]
    assert recording.stat().st_size > 0, "recording file is empty"

    mode = stat.S_IMODE(recording.stat().st_mode)
    assert mode == 0o600, f"voice recording file is not private: {oct(mode)}"

    dir_mode = stat.S_IMODE(out_dir.stat().st_mode)
    assert dir_mode == 0o700, (
        f"voice recording directory is not private: {oct(dir_mode)}"
    )
