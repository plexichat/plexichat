#!/usr/bin/env python3
"""Regression tests for the migration-version and docs-index gate.

Same two-sided contract as the other supply-chain gates: the check passes on
the real migration directory (and its documented index), and it fails on a
synthetic one that reintroduces the defects it exists to catch -- two
migrations claiming one version, or a docs index that no longer matches the
directory.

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
        self.assertIn("migration docs OK", result.stdout)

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

    def _tree_with_docs(self, migrations: dict[str, str], docs: str) -> Path:
        root = self._tree(migrations)
        docs_path = root / "docs" / "migrations.md"
        docs_path.parent.mkdir(parents=True)
        docs_path.write_text(docs, encoding="utf-8")
        return root

    def _run_docs(self, root: Path) -> subprocess.CompletedProcess[str]:
        return run(
            "--repo",
            str(root),
            "--dir",
            "migrations",
            "--docs",
            "docs/migrations.md",
        )

    def test_matching_docs_index_passes(self) -> None:
        root = self._tree_with_docs(
            {
                "015_session_index.py": MIGRATION.format(
                    version=15, slug="session index"
                ),
                "022_admin_audit_index.py": MIGRATION.format(
                    version=22, slug="admin audit index"
                ),
            },
            docs=(
                "| Version | File | Purpose |\n"
                "|---|---|---|\n"
                "| `015` | `015_session_index.py` | session index |\n"
                "| `022` | `022_admin_audit_index.py` | audit index |\n"
            ),
        )
        result = self._run_docs(root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("migration docs OK", result.stdout)

    def test_migration_missing_from_docs_fails(self) -> None:
        root = self._tree_with_docs(
            {
                "015_session_index.py": MIGRATION.format(
                    version=15, slug="session index"
                ),
                "022_admin_audit_index.py": MIGRATION.format(
                    version=22, slug="admin audit index"
                ),
            },
            docs=(
                "| Version | File | Purpose |\n"
                "|---|---|---|\n"
                "| `015` | `015_session_index.py` | session index |\n"
            ),
        )
        result = self._run_docs(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("migration 022", result.stderr)
        self.assertIn("is not in the docs index", result.stderr)

    def test_phantom_docs_row_fails(self) -> None:
        root = self._tree_with_docs(
            {"015_session_index.py": MIGRATION.format(version=15, slug="session")},
            docs=(
                "| Version | File | Purpose |\n"
                "|---|---|---|\n"
                "| `015` | `015_session_index.py` | session index |\n"
                "| `099` | `099_removed.py` | stale row |\n"
            ),
        )
        result = self._run_docs(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs index lists migration 099", result.stderr)
        self.assertIn("no such migration exists", result.stderr)

    def test_docs_filename_mismatch_fails(self) -> None:
        root = self._tree_with_docs(
            {"015_session_index.py": MIGRATION.format(version=15, slug="session")},
            docs=(
                "| Version | File | Purpose |\n"
                "|---|---|---|\n"
                "| `015` | `015_old_name.py` | renamed |\n"
            ),
        )
        result = self._run_docs(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs index names 015_old_name.py", result.stderr)
        self.assertIn("the file is 015_session_index.py", result.stderr)

    def test_duplicate_docs_row_fails(self) -> None:
        root = self._tree_with_docs(
            {"015_session_index.py": MIGRATION.format(version=15, slug="session")},
            docs=(
                "| Version | File | Purpose |\n"
                "|---|---|---|\n"
                "| `015` | `015_session_index.py` | first |\n"
                "| `015` | `015_session_index.py` | second |\n"
            ),
        )
        result = self._run_docs(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("version 015 is documented twice", result.stderr)

    def test_explicit_missing_docs_file_fails(self) -> None:
        root = self._tree(
            {"015_session_index.py": MIGRATION.format(version=15, slug="session")}
        )
        result = self._run_docs(root)
        self.assertEqual(result.returncode, 1)
        self.assertIn("migration docs index is missing", result.stderr)


if __name__ == "__main__":
    unittest.main()
