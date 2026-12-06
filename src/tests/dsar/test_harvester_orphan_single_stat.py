"""Bounded work: the DSAR export orphan sweep must stat each candidate once.

``_sweep_orphaned_files`` used to stat every file in the export directory
twice: once via ``Path.is_file()`` (the regular-file gate) and again via
``Path.stat().st_mtime`` (the retention check). The sweep runs on each harvest
cycle over the whole export directory, so the duplicate syscall was paid for
every candidate file on every cycle.
"""

import os
import time

from src.core.dsar.harvester import DSARHarvester


class _FakeDB:
    def fetch_all(self, _sql):
        # Nothing is referenced, so every file is an orphan candidate.
        return []


def test_sweep_stats_each_orphan_once(tmp_path, monkeypatch):
    export_dir = tmp_path / "exports"
    export_dir.mkdir()
    target = export_dir / "old.json"
    target.write_text("{}", encoding="utf-8")
    old = time.time() - 30 * 86400
    os.utime(target, (old, old))

    cfg = {
        "media": {"storage_backend": "local"},
        "dsar": {"local_path": str(export_dir)},
    }
    monkeypatch.setattr(
        "src.core.dsar.harvester.config.get",
        lambda section, default=None: cfg.get(section, default),
    )

    harvester = DSARHarvester(
        _FakeDB(), config_override={"harvester": {"retention_days": 7}}
    )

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
    # (which resolve os.stat at call time) are counted too, then restore
    # immediately so pytest teardown is unaffected.
    os.stat = counting_stat
    try:
        harvester._sweep_orphaned_files()
    finally:
        os.stat = real_stat

    assert not target.exists(), "stale orphan export file should have been swept"
    # Pre-fix: Path.is_file() + Path.stat() = two real stats on one path.
    assert len(counted) == 1, (
        "orphan export file was stat'd %d times in one sweep; reuse one stat "
        "for the regular-file gate and the retention mtime" % len(counted)
    )
