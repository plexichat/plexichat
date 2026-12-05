"""Discovery must fail closed when two migrations claim one version.

The tracker keys both applied history and the checksum baseline by the
version prefix. A collision is therefore ambiguous: only one file can ever be
recorded and the loser is silently skipped or wedges startup with a checksum
mismatch. The CI gate rejects collisions inside a single checked-in tree, but
it cannot see a rolling/blue-green deploy where two nodes carry different
files for the same version (e.g. ``015_session.py`` vs ``015_audit.py``).
Every node must refuse to discover such a set instead of applying one of them.
"""

from unittest.mock import MagicMock

import pytest

from src.core.migrations import validator


MIGRATION = '"""Migration 015: probe."""\n\ndef up(db): pass\n\ndef down(db): pass\n'


def _seed(root, names):
    root.mkdir()
    for name in names:
        (root / name).write_text(MIGRATION, encoding="utf-8")
    validator._clear_files_cache()
    return root


@pytest.mark.migrations
class TestDuplicateVersionDiscovery:
    def test_two_files_with_same_version_prefix_are_rejected(self, tmp_path):
        root = _seed(
            tmp_path / "migrations",
            ["015_session_index.py", "015_admin_audit_index.py"],
        )
        with pytest.raises(ValueError, match=r"015: .*015_admin_audit_index\.py"):
            validator.get_migration_files(str(root))

    def test_different_padding_of_same_version_is_rejected(self, tmp_path):
        # 015 and 15 are distinct strings but the same numeric version; the
        # tracker would treat them as two independent migrations.
        root = _seed(
            tmp_path / "migrations",
            ["015_session_index.py", "15_session_index_legacy.py"],
        )
        with pytest.raises(ValueError, match="Duplicate migration versions"):
            validator.get_migration_files(str(root))

    def test_distinct_versions_are_still_discovered(self, tmp_path):
        root = _seed(tmp_path / "migrations", ["001_ok.py", "002_ok.py"])
        files = validator.get_migration_files(str(root))
        assert [version for version, _ in files] == ["001", "002"]

    def test_apply_path_fails_closed_on_collision(self, tmp_path):
        from src.core.migrations.manager import MigrationManager

        root = _seed(
            tmp_path / "migrations",
            ["015_session_index.py", "015_admin_audit_index.py"],
        )
        db = MagicMock()
        db.type = "sqlite"
        db.config = {"type": "sqlite", "path": str(tmp_path / "probe.db")}
        manager = MigrationManager(db)
        manager.migrations_dir = root

        with pytest.raises(ValueError, match="Duplicate migration versions"):
            manager.get_pending_migrations()
