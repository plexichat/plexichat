"""Admin log reads reuse a single stat for existence + version keying.

``read_log_lines`` used to stat the same log file three times per poll
(``Path.exists()``, ``Path.is_file()`` and ``file_version()``) to key its
bounded filter index. One stat now feeds all three decisions. The version is
still computed fresh from (mtime_ns, size), so mtime invalidation stays
immediate. This pins the real disk-stat count without depending on timing.
"""

import os
from pathlib import Path

import pytest

from src.core.admin import logs as admin_logs


@pytest.fixture(autouse=True)
def _clean_index():
    admin_logs.clear_log_filter_index()
    yield
    admin_logs.clear_log_filter_index()


def _count_log_stats(monkeypatch, log: Path):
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


def test_log_read_pays_one_real_stat(tmp_path, monkeypatch):
    """One read of an unchanged log file pays exactly one stat, not three."""
    log = tmp_path / "app.log"
    log.write_text("2026-11-16 12:00:00,000 - INFO - hello\n")
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    stats = _count_log_stats(monkeypatch, log)

    result = admin_logs.read_log_lines("app.log", limit=5, offset=0)

    assert result["total_lines"] == 1
    # Pre-fix: exists() + is_file() + file_version() = 3 stats on this path.
    assert len(stats) == 1, (
        f"log file was stat'd {len(stats)} times for one read; the stat result "
        "must be reused for existence and version keying"
    )


def test_repeated_polls_stay_bounded(tmp_path, monkeypatch):
    """Twenty identical polls pay one stat each and one parse total."""
    log = tmp_path / "app.log"
    log.write_text("2026-11-16 12:00:00,000 - INFO - hello\n")
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)
    stats = _count_log_stats(monkeypatch, log)

    parses = []
    original = admin_logs._read_filtered

    def counting(*args, **kwargs):
        parses.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(admin_logs, "_read_filtered", counting)
    for _ in range(20):
        admin_logs.read_log_lines("app.log", limit=5, offset=0)

    assert len(stats) == 20
    assert len(parses) == 1
    assert admin_logs.index_stats()["entries"] == 1


def test_edit_still_invalidates_immediately(tmp_path, monkeypatch):
    """No staleness window: an mtime change forces a fresh parse."""
    import time

    log = tmp_path / "app.log"
    log.write_text("2026-11-16 12:00:00,000 - INFO - first\n")
    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: tmp_path)

    parses = []
    original = admin_logs._read_filtered

    def counting(*args, **kwargs):
        parses.append(args)
        return original(*args, **kwargs)

    monkeypatch.setattr(admin_logs, "_read_filtered", counting)
    admin_logs.read_log_lines("app.log", limit=5, offset=0)
    future = time.time() + 5
    os.utime(log, (future, future))
    admin_logs.read_log_lines("app.log", limit=5, offset=0)
    assert len(parses) == 2
