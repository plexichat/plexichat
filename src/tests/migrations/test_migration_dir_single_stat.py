"""get_migration_files must stat the migrations directory only once per call.

The admin migration status/detail endpoints call this helper on every poll. It
used to stat ``migrations_dir`` twice: once via ``os.path.isdir`` (existence
gate) and again via ``os.stat`` (the directory-mtime cache version key).
"""

import os

from src.core.migrations import validator


def test_get_migration_files_stats_directory_once(tmp_path, monkeypatch):
    validator._clear_files_cache()
    migrations_dir = tmp_path / "migrations"
    migrations_dir.mkdir()
    (migrations_dir / "007_first.py").write_text("def up(db): pass\n")

    target = os.fspath(migrations_dir)
    real_stat = os.stat
    stats = []

    def counting_stat(path, *args, **kwargs):
        try:
            p = os.fspath(path)
        except TypeError:
            p = str(path)
        if str(p) == target:
            stats.append(p)
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", counting_stat)

    files = validator.get_migration_files(target)
    assert [version for version, _ in files] == ["007"]

    # A single stat must serve both the existence check and the version key.
    assert len(stats) == 1, (
        f"migration directory was stat'd {len(stats)} times in one "
        "get_migration_files call; reuse one stat for existence + version key"
    )
