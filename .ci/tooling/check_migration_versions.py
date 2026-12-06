#!/usr/bin/env python3
"""Fail when two migrations claim the same version.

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

Usage::

    python .ci/tooling/check_migration_versions.py
    python .ci/tooling/check_migration_versions.py --dir /tmp/migrations
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIR = Path("src/core/migrations/migrations")

# ``022_admin_audit_target_created_index.py``: a zero-padded version prefix and
# a snake-case slug. The exact width is not enforced (``1000_`` may exist one
# day); ordering is numeric, not lexical.
NAME_RE = re.compile(r"^(?P<version>\d{3,})_(?P<slug>[a-z0-9_]+)\.py$")
# ``Migration 022: ...`` / ``MIGRATION 22 - ...`` at the start of the docstring.
DOC_VERSION_RE = re.compile(
    r"^\s*(?:Migration|MIGRATION)\s+(?P<version>\d{1,4})\b",
)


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
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    migrations_dir = args.dir if args.dir.is_absolute() else repo / args.dir
    errors = check(migrations_dir)
    if errors:
        print(
            "FAIL: migration version numbers are not unique/consistent",
            file=sys.stderr,
        )
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print("migration versions OK: every migration owns a distinct version")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
