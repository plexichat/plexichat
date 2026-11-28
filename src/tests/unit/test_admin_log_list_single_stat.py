"""Bounded work: list_logs() must stat each listed log file exactly once."""

import os

from src.core.admin import logs as admin_logs


def test_list_logs_stats_each_file_once(tmp_path, monkeypatch):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    target = log_dir / "app.log"
    target.write_text("hello\n", encoding="utf-8")
    (log_dir / "notes.txt").write_text("ignored", encoding="utf-8")

    monkeypatch.setattr(admin_logs, "get_log_dir", lambda: log_dir)

    real_stat = os.stat
    counted = []
    target_fs = os.fspath(target)

    def counting_stat(path, *args, **kwargs):
        try:
            if os.fspath(path) == target_fs:
                counted.append(target_fs)
        except TypeError:
            pass
        return real_stat(path, *args, **kwargs)

    # Patch the shared os module directly so pathlib's Path.is_file()/stat()
    # (which look up os.stat at call time) are counted too, then restore
    # immediately so pytest teardown is unaffected.
    os.stat = counting_stat
    try:
        result = admin_logs.list_logs()
    finally:
        os.stat = real_stat

    assert [row["filename"] for row in result] == ["app.log"]
    # Pre-fix: item.is_file() + item.stat() = two real stats on one path.
    assert len(counted) == 1, (
        "expected exactly one stat per listed log file, got %d" % len(counted)
    )
