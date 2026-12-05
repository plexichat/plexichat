#!/usr/bin/env python3
"""Regression tests for the migration-version gate.

Same two-sided contract as the other supply-chain gates: the check passes on
the real migration directory, and it fails on a synthetic one that reintroduces
the defect it exists to catch (two migrations claiming one version).

Run with: python .ci/tooling/test_migration_versions.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SCRIPT = HERE / "check_migration_versions.py"

MIGRATION = '''"""Migration {version:03d}: {slug}."""


def up(db):
    pass


def down(db):
    pass
'''


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )


def run_in(root: Path) -> subprocess.CompletedProcess[str]:
    """Run the gate against a synthetic tree whose migrations live in ``migrations/``."""
    return run("--repo", str(root), "--dir", "migrations")


class MigrationVersionGateTest(unittest.TestCase):
    def _tree(self, files: dict[str, str]) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        target = root / "migrations"
        target.mkdir()
        for name, content in files.items():
            (target / name).write_text(content, encoding="utf-8")
        return root

    def test_real_tree_has_unique_versions(self) -> None:
        result = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("migration versions OK", result.stdout)

    def test_duplicate_version_fails(self) -> None:
        root = self._tree(
            {
                "015_session_index.py": MIGRATION.format(
                    version=15, slug="session index"
                ),
                "015_admin_audit_index.py": MIGRATION.format(
                    version=15, slug="admin audit index"
                ),
            }
        )
        result = run_in(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("version 015 is claimed by 2 migrations", result.stderr)

    def test_distinct_versions_pass(self) -> None:
        root = self._tree(
            {
                "015_session_index.py": MIGRATION.format(
                    version=15, slug="session index"
                ),
                "022_admin_audit_index.py": MIGRATION.format(
                    version=22, slug="admin audit index"
                ),
            }
        )
        result = run_in(root)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unparseable_filename_fails(self) -> None:
        root = self._tree({"session_index.py": "def up(db):\n    pass\n"})
        result = run_in(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("migration filenames must look like", result.stderr)

    def test_docstring_must_match_filename(self) -> None:
        # The renamed 015 -> 022 migration kept announcing 015 in its docstring.
        root = self._tree(
            {"022_admin_audit_index.py": MIGRATION.format(version=15, slug="audit")}
        )
        result = run_in(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docstring announces migration 015", result.stderr)

    def test_docstring_without_version_is_allowed(self) -> None:
        root = self._tree(
            {"007_bookmarks.py": '"""Bookmark indexes."""\n\ndef up(db):\n    pass\n'}
        )
        result = run_in(root)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
