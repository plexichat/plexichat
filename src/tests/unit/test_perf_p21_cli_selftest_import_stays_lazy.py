"""PERF: the CLI must not import the self-test harness at module scope.

``src/cli/main.py`` used to import ``handle_selftest`` eagerly. The harness
module pulls in uvicorn and requests (~1.5s of cold import on this box), so
every subcommand -- ``start``, ``version``, ``migrate-db``, ``pre-flight`` --
paid for a harness only ``self-test`` uses. The import now lives inside
``_cmd_self_test``.

The child interpreter is required for the isolation assertion: the pytest
process has already imported the API and self-test trees, so its
``sys.modules`` cannot prove what importing the CLI does on its own.
"""

import ast
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_MAIN_PY = PROJECT_ROOT / "src" / "cli" / "main.py"

pytestmark = pytest.mark.unit

_CHILD = """
import sys
sys.path[:0] = [{root!r}, {src!r}]
import src.cli.main  # noqa: F401
leaked = sorted(
    name for name in ("src.cli.selftest", "requests", "uvicorn")
    if name in sys.modules
)
assert not leaked, f"importing src.cli.main pulled in {{leaked}}"
print("CLI_IMPORT_ISOLATED")
"""


def _main_tree():
    return ast.parse(_MAIN_PY.read_text(encoding="utf-8"))


def test_importing_cli_does_not_load_selftest_dependencies(tmp_path):
    """A bare CLI import stays free of the self-test harness imports."""
    code = _CHILD.format(root=str(PROJECT_ROOT), src=str(PROJECT_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    assert "CLI_IMPORT_ISOLATED" in result.stdout


def test_main_has_no_module_scope_selftest_import():
    """Nothing at module scope may import the harness again."""
    offenders = []
    for node in _main_tree().body:
        if isinstance(node, ast.ImportFrom) and node.module == "src.cli.selftest":
            offenders.append(node.module)
        elif isinstance(node, ast.Import):
            offenders.extend(
                alias.name for alias in node.names if alias.name == "src.cli.selftest"
            )
    assert offenders == []


def test_self_test_command_imports_harness_locally():
    """The one remaining import is inside ``_cmd_self_test``."""
    fn = next(
        node
        for node in _main_tree().body
        if isinstance(node, ast.FunctionDef) and node.name == "_cmd_self_test"
    )
    imports = [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.ImportFrom) and node.module == "src.cli.selftest"
    ]
    assert len(imports) == 1
    assert [alias.name for alias in imports[0].names] == ["handle_selftest"]
