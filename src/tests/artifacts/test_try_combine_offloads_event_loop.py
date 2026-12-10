"""ffmpeg work in ``_try_combine`` must run off the event loop.

The recording stop path is scheduled onto the request event loop (see
``RecordingManager._schedule``) and then concatenates SFU segments by
invoking ffmpeg through ``subprocess.run``. ``subprocess.run`` blocks until
the child exits - up to the 300 s combine timeout - so while ffmpeg worked,
every concurrent request on that loop was frozen. The combine must be
dispatched to a worker thread (``asyncio.to_thread``) so the loop stays free.

The heartbeat below is a loop task: a worker-thread ffmpeg observes it flip
during its run, an inline ffmpeg can only observe it after the run.
"""

import asyncio
import threading
from pathlib import Path
from types import SimpleNamespace

from src.core.artifacts.recording import RecordingManager


def _recorder() -> RecordingManager:
    recorder = RecordingManager.__new__(RecordingManager)
    recorder._recording_format = "webm"
    recorder._cleanup_file = lambda path: None
    return recorder


def test_try_combine_runs_ffmpeg_off_event_loop(tmp_path, monkeypatch) -> None:
    segments = []
    for i in range(2):
        seg = tmp_path / f"seg_{i}.webm"
        seg.write_bytes(b"x")
        segments.append(str(seg))

    loop_thread = threading.get_ident()
    ffmpeg_threads = []
    loop_alive_during_ffmpeg = []
    loop_alive = threading.Event()

    def fake_run(cmd, **kwargs):
        ffmpeg_threads.append(threading.get_ident())
        if cmd[:2] == ["ffmpeg", "-version"]:
            return SimpleNamespace(returncode=0)
        # The combine is the long call: record whether a loop task ran while
        # it was "working". A bounded wait keeps a blocking implementation a
        # fast, clean failure instead of a hang.
        loop_alive_during_ffmpeg.append(loop_alive.wait(timeout=2.0))
        Path(cmd[-1]).write_bytes(b"combined")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("src.core.artifacts.recording.subprocess.run", fake_run)

    async def scenario():
        async def heartbeat():
            loop_alive.set()
            await asyncio.sleep(0)

        tick = asyncio.create_task(heartbeat())
        result = await _recorder()._try_combine(segments)
        tick.cancel()
        return result

    result = asyncio.run(scenario())

    assert result is not None
    assert ffmpeg_threads, "ffmpeg was never invoked"
    assert all(thread != loop_thread for thread in ffmpeg_threads), (
        "ffmpeg subprocess.run executed on the event-loop thread"
    )
    assert loop_alive_during_ffmpeg == [True], (
        "the event loop did not run while ffmpeg was combining segments"
    )
