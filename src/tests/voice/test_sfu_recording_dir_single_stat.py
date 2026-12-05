"""A recording-start path gate must stat the output directory only once.

``resolve_recording_dir`` used to call ``Path.exists()`` and then
``Path.is_dir()`` on the very same output-directory path. Both go through
``os.stat``, so every ``start_recording`` request paid two metadata syscalls
for the same path and could observe two different snapshots if the directory
was replaced between them. One stat must serve both the existence gate and
the regular-directory check.
"""

from __future__ import annotations

import os
import sys
import types

import pytest

from src.core.voice.signaling.sfu import paths as sfu_paths


def _no_config(monkeypatch):
    """Keep the trust-boundary config branch out of the syscall count."""
    fake = types.ModuleType("utils.config")
    fake.get = lambda *args, **kwargs: {}
    monkeypatch.setitem(sys.modules, "utils.config", fake)


def _count_stats(target, monkeypatch):
    real_stat = os.stat
    hits: list[str] = []

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == os.fspath(target):
                hits.append(os.fspath(target))
        except (TypeError, ValueError):
            pass
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)
    return hits


def test_existing_directory_is_stat_once(tmp_path, monkeypatch):
    _no_config(monkeypatch)
    target = tmp_path / "records"
    target.mkdir()
    hits = _count_stats(target, monkeypatch)

    resolved = sfu_paths.resolve_recording_dir(str(target))

    assert resolved == target.resolve()
    assert len(hits) == 1, (
        f"resolve_recording_dir stat'd {target} {len(hits)} times; reuse one "
        "stat for the existence gate and the directory check"
    )


def test_regular_file_is_rejected_with_one_stat(tmp_path, monkeypatch):
    _no_config(monkeypatch)
    target = tmp_path / "not-a-dir"
    target.write_text("x")
    hits = _count_stats(target, monkeypatch)

    with pytest.raises(ValueError, match="not a directory"):
        sfu_paths.resolve_recording_dir(str(target))

    assert len(hits) == 1, (
        f"rejecting a non-directory stat'd {target} {len(hits)} times"
    )


def test_missing_path_is_allowed_with_one_stat(tmp_path, monkeypatch):
    _no_config(monkeypatch)
    target = tmp_path / "not-created-yet"
    hits = _count_stats(target, monkeypatch)

    resolved = sfu_paths.resolve_recording_dir(str(target))

    assert resolved == target.resolve()
    assert len(hits) == 1, (
        f"missing output path was stat'd {len(hits)} times; one probe suffices"
    )
