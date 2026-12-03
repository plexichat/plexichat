"""Bounded work: a recording-combine result must be stat'd exactly once.

``_try_combine`` used to call ``os.path.isfile(out_path)`` (an ``os.stat`` on
the output file) and then ``os.path.getsize(out_path)`` (a second ``os.stat``
on that same file) on every multi-segment recording stop. One stat serves both
the regular-file gate and the non-empty check.
"""

import asyncio
import os
from pathlib import Path
from types import SimpleNamespace

from src.core.artifacts.recording import RecordingManager


def _recorder() -> RecordingManager:
    recorder = RecordingManager.__new__(RecordingManager)
    recorder._recording_format = "webm"
    recorder._cleanup_file = lambda path: None
    return recorder


def _count_stats(out_path: str, monkeypatch):
    """Count real os.stat calls landing on ``out_path`` during a combine."""
    real_stat = os.stat
    hits = []

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == out_path:
                hits.append(os.fspath(path))
        except TypeError:
            pass
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)
    return hits


def test_try_combine_stats_output_once(tmp_path: Path, monkeypatch) -> None:
    segments = []
    for i in range(2):
        seg = tmp_path / f"seg_{i}.webm"
        seg.write_bytes(b"x")
        segments.append(str(seg))

    produced = {}

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["ffmpeg", "-version"]:
            return SimpleNamespace(returncode=0)
        out = Path(cmd[-1])
        out.write_bytes(b"combined-audio")
        produced["path"] = str(out)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("src.core.artifacts.recording.subprocess.run", fake_run)
    hits = []
    real_stat = os.stat

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == produced.get("path"):
                hits.append(os.fspath(path))
        except TypeError:
            pass
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)
    result = asyncio.run(_recorder()._try_combine(segments))
    assert result == produced["path"]
    # Pre-fix: os.path.isfile() + os.path.getsize() = 2 stats on one path.
    assert len(hits) == 1, (
        f"combine output was stat'd {len(hits)} times in one _try_combine call; "
        "reuse one stat for the file gate and the size check"
    )


def test_try_combine_rejects_empty_output_with_one_stat(
    tmp_path: Path, monkeypatch
) -> None:
    """An empty/zero-byte output must also pay only one stat."""
    segments = []
    for i in range(2):
        seg = tmp_path / f"seg_{i}.webm"
        seg.write_bytes(b"x")
        segments.append(str(seg))

    produced = {}

    def fake_run(cmd, **kwargs):
        if cmd[:2] == ["ffmpeg", "-version"]:
            return SimpleNamespace(returncode=0)
        out = Path(cmd[-1])
        out.write_bytes(b"")  # empty output -> combine reports failure
        produced["path"] = str(out)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("src.core.artifacts.recording.subprocess.run", fake_run)
    hits = []
    real_stat = os.stat

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == produced.get("path"):
                hits.append(os.fspath(path))
        except TypeError:
            pass
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)
    result = asyncio.run(_recorder()._try_combine(segments))
    assert result is None
    assert len(hits) == 1, (
        f"empty combine output was stat'd {len(hits)} times; one stat suffices "
        "for the file gate and the size check"
    )
