"""Admin log reads must not stat the log file on every poll.

``read_log_lines`` keys its bounded filter index on ``file_version`` (an
``os.stat`` of the log file). An unchanged log was re-stat'd on every admin
poll even though the parsed result was already cached. This pins the real
disk-stat count so the throttle cannot regress.
"""

import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.core.admin import logs as admin_logs


@pytest.fixture(autouse=True)
def _reset_log_caches():
    admin_logs.clear_log_filter_index()
    yield
    admin_logs.clear_log_filter_index()


def _seed(tmp_path: Path, name: str = "latest.log") -> Path:
    log = tmp_path / name
    log.write_text(
        "2026-11-16 12:00:00,000 - INFO - hello world\n"
        "2026-11-16 12:00:01,000 - ERROR - failed request\n"
    )
    return log


def _count_stats(monkeypatch, log: Path, clock):
    """Count real os.stat() calls on the log path; isolate file_version's stat."""
    # The existence guards also stat; stub them so the count is the version
    # token's stat only.
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(Path, "is_file", lambda self: True)
    monkeypatch.setattr(
        admin_logs, "time", SimpleNamespace(monotonic=lambda: clock[0]), raising=False
    )
    real_stat = os.stat
    stats = []

    def counting_stat(path, *args, **kwargs):
        try:
            p = os.fspath(path)
        except TypeError:
            p = str(path)
        if str(p) == str(log):
            stats.append(str(p))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)
    return stats


def test_log_file_version_stat_is_throttled_across_polls(tmp_path, monkeypatch):
    """Repeated polls of an unchanged log file pay at most one real stat."""
    log = _seed(tmp_path)
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    frozen = [time.monotonic()]
    stats = _count_stats(monkeypatch, log, frozen)

    for _ in range(3):
        admin_logs.read_log_lines("latest.log", limit=5, offset=0)

    # Pre-fix: file_version() stats the log on every read (3 stats here).
    assert len(stats) <= 1, (
        f"log file was stat'd {len(stats)} times for three consecutive reads; "
        "the mtime is unchanged and the version token must be throttled"
    )


def test_log_version_cache_is_bounded(tmp_path, monkeypatch):
    """The version memo is LRU-bounded - many viewed logs cannot grow it."""
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    frozen = [time.monotonic()]
    _count_stats(monkeypatch, tmp_path / "latest.log", frozen)
    for i in range(40):
        _seed(tmp_path, name=f"app{i}.log")
    for i in range(40):
        admin_logs.read_log_lines(f"app{i}.log", limit=1, offset=0)
    assert len(admin_logs._log_version_cache) <= admin_logs._LOG_VERSION_CACHE_MAX


def test_log_version_refreshes_after_window(tmp_path, monkeypatch):
    """A real on-disk edit is observed once the ceiling elapses."""
    log = _seed(tmp_path)
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    frozen = [time.monotonic()]
    stats = _count_stats(monkeypatch, log, frozen)

    admin_logs.read_log_lines("latest.log", limit=2, offset=0)
    admin_logs.read_log_lines("latest.log", limit=2, offset=0)
    assert len(stats) <= 1
    stats.clear()

    frozen[0] += admin_logs._LOG_VERSION_MAX_AGE_SECONDS + 1.0
    admin_logs.read_log_lines("latest.log", limit=2, offset=0)
    assert len(stats) == 1
