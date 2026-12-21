"""Regression tests for .ci/tooling/check_quickstart_commands.py.

The quickstart docs are copy-paste instructions, so a stale subcommand,
service name or env var is a first-run failure. These tests pin both sides:
the checker must accept the committed docs, and it must reject references
that do not exist.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_checker():
    spec = importlib.util.spec_from_file_location(
        "check_quickstart_commands",
        REPO_ROOT / ".ci" / "tooling" / "check_quickstart_commands.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # ``dataclass`` looks its module up in ``sys.modules`` while building the
    # class, so register it before executing (same pattern as
    # test_check_version_sync.py).
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_quickstart_docs_reference_existing_entry_points() -> None:
    checker = _load_checker()
    findings, commands = checker.check_docs(checker.DEFAULT_DOCS)
    assert commands > 0
    assert [finding.format() for finding in findings] == []


def test_checker_rejects_unknown_entry_points(tmp_path: Path) -> None:
    doc = tmp_path / "quickstart.md"
    doc.write_text(
        "```bash\npython main.py frobnicate\nexport NOT_A_REAL_VAR=1\n```\n",
        encoding="utf-8",
    )
    checker = _load_checker()
    findings, _commands = checker.check_docs([doc])
    assert {finding.kind for finding in findings} == {"CLI subcommand", "env var"}
