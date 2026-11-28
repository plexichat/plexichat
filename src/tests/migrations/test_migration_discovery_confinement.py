"""Regression: migration discovery must confine directory-listed filenames.

A filename in the migrations directory is attacker-influenced data. Discovery
used to join it onto the root with a plain ``os.path.join`` and hand the result
to callers that open -- and even import -- it, so a planted symlink could read
or execute a file outside the migrations root.
"""

import os

from src.core.migrations import validator


def _seed(tmp_path):
    root = tmp_path / "migrations"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.py"
    secret.write_text("SECRET = 1\n")
    (root / "001_ok.py").write_text("def up(db): pass\n")
    validator._clear_files_cache()
    return root, secret


def test_legitimate_in_root_file_is_discovered(tmp_path):
    root, _ = _seed(tmp_path)
    files = validator.get_migration_files(str(root))
    assert [version for version, _ in files] == ["001"]
    assert os.path.realpath(files[0][1]) == str(root / "001_ok.py")


def test_symlink_to_outside_file_is_skipped(tmp_path):
    root, secret = _seed(tmp_path)
    (root / "002_link.py").symlink_to(secret)
    files = validator.get_migration_files(str(root))
    assert [version for version, _ in files] == ["001"]


def test_symlink_to_absolute_path_is_skipped(tmp_path):
    root, _ = _seed(tmp_path)
    (root / "003_abs.py").symlink_to("/etc/passwd")
    files = validator.get_migration_files(str(root))
    assert [version for version, _ in files] == ["001"]


def test_traversal_and_absolute_names_are_skipped(tmp_path, monkeypatch):
    root, _ = _seed(tmp_path)
    real_listdir = os.listdir

    def hostile_listdir(path):
        entries = real_listdir(path)
        if os.fspath(path) == str(root):
            entries = list(entries) + [
                "004_x/../../outside/secret.py",
                "005_ok.py",
            ]
        return entries

    monkeypatch.setattr(validator.os, "listdir", hostile_listdir)
    files = validator.get_migration_files(str(root))
    assert [version for version, _ in files] == ["001", "005"]
