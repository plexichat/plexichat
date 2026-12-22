#!/usr/bin/env python3
"""Fail when two migrations claim the same version or the docs index drifts.

A migration's version is its filename prefix, and the tracker keys both the
applied history and the checksum record by that number. Two files sharing a
number are therefore not a cosmetic problem: the second one can never be
applied, and once the first has been recorded the server refuses to start with
"Migration NNN is BLOCKED: checksum mismatch with recorded history", because
the frontend module for that version no longer hashes to the recorded value.

That is exactly what happened with two ``015_*`` migrations (a session index and
an admin-audit index): every install that had already applied one of them was
wedged. This gate fails closed on the condition instead, before the code can
ship.

It also rejects a migration whose module docstring still announces a different
number than its filename, which is what a hand-renumber leaves behind.

Finally, when run against the real repository it cross-checks the documented
migration index (``docs/migrations.md`` and ``docs/migration-reference.md``)
against the files on disk: every migration must have exactly one row, the row
must name the real file, and no row may document a version that does not exist.
The index rots silently otherwise -- this is how the docs stopped at ``033``
while the directory had grown to ``039``.

Usage::

    python .ci/tooling/check_migration_versions.py
    python .ci/tooling/check_migration_versions.py --dir /tmp/migrations
    python .ci/tooling/check_migration_versions.py --docs docs/migrations.md
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIR = Path("src/core/migrations/migrations")
# Documentation pages that carry the per-version migration index. Each table
# row starts with the version in backticks and names the file in backticks.
DEFAULT_DOCS = (
    Path("docs/migrations.md"),
    Path("docs/migration-reference.md"),
)

# ``022_admin_audit_target_created_index.py``: a zero-padded version prefix and
# a snake-case slug. The exact width is not enforced (``1000_`` may exist one
# day); ordering is numeric, not lexical.
NAME_RE = re.compile(r"^(?P<version>\d{3,})_(?P<slug>[a-z0-9_]+)\.py$")
# ``Migration 022: ...`` / ``MIGRATION 22 - ...`` at the start of the docstring.
DOC_VERSION_RE = re.compile(
    r"^\s*(?:Migration|MIGRATION)\s+(?P<version>\d{1,4})\b",
)
# A docs index row: ``| `034` | `034_pinned_message_index.py` | ... |`` or,
# in the reference page, ``| `034` | [`034_....py`](...) | ... |``.
DOC_ROW_VERSION_RE = re.compile(r"^\|\s*`(?P<version>\d{3,})`\s*\|")
DOC_ROW_FILE_RE = re.compile(r"`(?P<file>[^`]+\.py)`")


def _docstring_version(path: Path) -> int | None:
    """The version announced in the module docstring, if it announces one."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError:
        return None
    docstring = ast.get_docstring(tree, clean=True) or ""
    match = DOC_VERSION_RE.match(docstring)
    if match is None:
        return None
    return int(match.group("version"))


def check(migrations_dir: Path) -> list[str]:
    """Return every version problem in ``migrations_dir``."""
    errors: list[str] = []
    if not migrations_dir.is_dir():
        return [f"migrations directory is missing: {migrations_dir}"]

    by_version: dict[int, list[Path]] = {}
    for path in sorted(migrations_dir.glob("*.py")):
        # ``__init__.py`` is the package itself, not a migration.
        if path.name.startswith("_"):
            continue
        match = NAME_RE.match(path.name)
        if match is None:
            errors.append(
                f"{path.name}: migration filenames must look like "
                "'022_what_it_changes.py' (zero-padded version, snake-case slug)"
            )
            continue

        version = int(match.group("version"))
        by_version.setdefault(version, []).append(path)

        announced = _docstring_version(path)
        if announced is not None and announced != version:
            errors.append(
                f"{path.name}: docstring announces migration {announced:03d} "
                f"but the filename says {version:03d}; renumbering has to update both"
            )

    for version, paths in sorted(by_version.items()):
        if len(paths) > 1:
            names = ", ".join(entry.name for entry in paths)
            errors.append(
                f"version {version:03d} is claimed by {len(paths)} migrations "
                f"({names}); the tracker records history per version, so only one "
                "of them can ever apply and the other blocks startup with a "
                "checksum mismatch"
            )

    return errors


def check_docs(migrations_dir: Path, docs_path: Path) -> list[str]:
    """Return drift between ``migrations_dir`` and a documented index table.

    The docs table is the human index of the migration series, so it has to
    track the directory exactly: one row per migration, naming the real file,
    and no row for a version that no longer exists.
    """
    errors: list[str] = []
    if not docs_path.is_file():
        return [f"migration docs index is missing: {docs_path}"]

    actual: dict[int, str] = {}
    for path in sorted(migrations_dir.glob("*.py")):
        if path.name.startswith("_"):
            continue
        match = NAME_RE.match(path.name)
        if match is not None:
            actual[int(match.group("version"))] = path.name

    documented: dict[int, str] = {}
    in_migration_table = False
    for lineno, line in enumerate(
        docs_path.read_text(encoding="utf-8").splitlines(), 1
    ):
        stripped = line.strip()
        if not stripped.startswith("|"):
            in_migration_table = False
            continue
        if re.match(r"^\|\s*Version\s*\|\s*File\s*\|", stripped):
            in_migration_table = True
            continue
        if not in_migration_table:
            continue
        version_match = DOC_ROW_VERSION_RE.match(stripped)
        if version_match is None:
            continue
        file_match = DOC_ROW_FILE_RE.search(stripped)
        if file_match is None:
            errors.append(
                f"{docs_path}:{lineno}: migration row has no backticked .py file"
            )
            continue
        version = int(version_match.group("version"))
        if version in documented:
            errors.append(
                f"{docs_path}:{lineno}: version {version:03d} is documented twice"
            )
            continue
        documented[version] = file_match.group("file")

    for version in sorted(set(actual) - set(documented)):
        errors.append(
            f"{docs_path}: migration {version:03d} ({actual[version]}) is not in "
            "the docs index"
        )
    for version in sorted(set(documented) - set(actual)):
        errors.append(
            f"{docs_path}: docs index lists migration {version:03d} "
            f"({documented[version]}) but no such migration exists"
        )
    for version in sorted(set(actual) & set(documented)):
        if actual[version] != documented[version]:
            errors.append(
                f"{docs_path}: docs index names {documented[version]} for version "
                f"{version:03d}, but the file is {actual[version]}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        type=Path,
        default=REPO_ROOT,
        help="repository root (default: the directory above this script)",
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_DIR,
        help=f"migrations directory, relative to --repo (default: {DEFAULT_DIR})",
    )
    parser.add_argument(
        "--docs",
        type=Path,
        action="append",
        default=None,
        metavar="PATH",
        help=(
            "documented migration index to cross-check, relative to --repo "
            "(repeatable; default: docs/migrations.md and "
            "docs/migration-reference.md when --dir is the repository's own)"
        ),
    )
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    migrations_dir = args.dir if args.dir.is_absolute() else repo / args.dir
    errors = check(migrations_dir)

    if args.docs is not None:
        docs_paths = [path if path.is_absolute() else repo / path for path in args.docs]
    elif migrations_dir == repo / DEFAULT_DIR:
        docs_paths = [repo / path for path in DEFAULT_DOCS if (repo / path).is_file()]
    else:
        docs_paths = []
    for docs_path in docs_paths:
        errors.extend(check_docs(migrations_dir, docs_path))

    if errors:
        print(
            "FAIL: migration versions or docs index are inconsistent",
            file=sys.stderr,
        )
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print("migration versions OK: every migration owns a distinct version")
    if docs_paths:
        print(
            f"migration docs OK: {len(docs_paths)} index page(s) match the directory"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
