"""SEC400 invariant: child processes get an allowlisted environment.

The server environment holds the deployment's secrets (database credentials,
signing keys, encryption material). A spawned child -- above all a native
media parser fed untrusted bytes -- must not inherit them: a crash dump, a
diagnostic log or a compromised parser would otherwise leak everything the
API process knows. Loader overrides (``LD_PRELOAD``, ``LD_LIBRARY_PATH``,
``PYTHONPATH``) are equally unwanted in a child.

Two things are locked down here:

* every process launch in ``src/`` passes ``env=subprocess_env()`` (or an
  equivalent call to that helper), never ``env=None`` or ``os.environ``;
* the helper itself keeps only the documented runtime names and drops
  everything else, case-insensitively for Windows-style names.

The SEC400 bounded-exec invariant covers the complementary rules (no shell,
always a timeout). Detection is AST-based and only parses files that mention a
process sink, so the scan stays fast and deterministic.
"""

import ast
import os
from pathlib import Path

import pytest

from src.utils.subprocess_env import INHERITED_ENV_NAMES, subprocess_env

pytestmark = [pytest.mark.security, pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "src"

SUBPROCESS_FUNCS = frozenset(
    {
        "run",
        "call",
        "Popen",
        "check_output",
        "check_call",
        "getoutput",
        "getstatusoutput",
    }
)

ENV_HELPER = "subprocess_env"


# ---------------------------------------------------------------------------
# The helper's allowlist
# ---------------------------------------------------------------------------


def test_runtime_names_are_kept_and_everything_else_is_dropped():
    environ = {
        "PATH": "/usr/bin",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "DATABASE_URL": "postgresql://user:pass@db/plexichat",
        "PLEXICHAT_JWT_SECRET": "signing-material",
        "PLEXICHAT_ENCRYPTION_KEY": "kek",
        "AWS_SECRET_ACCESS_KEY": "aws",
        "HTTP_PROXY": "http://proxy",
        "LD_PRELOAD": "/tmp/evil.so",
        "LD_LIBRARY_PATH": "/tmp",
        "PYTHONPATH": "/tmp",
        "PYTHONSTARTUP": "/tmp/evil.py",
    }
    assert subprocess_env(environ) == {
        "PATH": "/usr/bin",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
    }


def test_windows_names_match_case_insensitively_and_keep_their_spelling():
    environ = {"SystemRoot": r"C:\Windows", "Path": r"C:\bin", "windir": r"C:\W"}
    assert subprocess_env(environ) == {
        "SystemRoot": r"C:\Windows",
        "Path": r"C:\bin",
        "windir": r"C:\W",
    }


def test_input_mapping_is_never_modified():
    environ = {"PATH": "/usr/bin", "SECRET": "x"}
    before = dict(environ)
    subprocess_env(environ)
    assert environ == before


def test_default_is_a_detached_copy_of_the_process_environment(monkeypatch):
    monkeypatch.setenv("PLEXICHAT_TEST_SECRET", "x")
    env = subprocess_env()
    assert "PLEXICHAT_TEST_SECRET" not in env
    assert {name.upper() for name in env} <= INHERITED_ENV_NAMES
    env["PATH"] = "/mutated"
    assert os.environ.get("PATH") != "/mutated"


def test_allowlist_contains_no_credential_or_loader_overrides():
    hostile = {
        "DATABASE_URL",
        "PLEXICHAT_JWT_SECRET",
        "PLEXICHAT_ENCRYPTION_KEY",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "AWS_SECRET_ACCESS_KEY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
    }
    assert not (INHERITED_ENV_NAMES & hostile)


# ---------------------------------------------------------------------------
# The source ratchet
# ---------------------------------------------------------------------------


def _root_name(node):
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _import_origins(tree):
    """Map local name -> ('subprocess', imported symbol or None)."""
    origins = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "subprocess":
                    origins[alias.asname or "subprocess"] = ("subprocess", None)
        elif isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                origins[alias.asname or alias.name] = ("subprocess", alias.name)
    return origins


def _enclosing_function_map(tree):
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    result = {}
    for node in ast.walk(tree):
        current = parent.get(node)
        name = "<module>"
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = current.name
                break
            current = parent.get(current)
        result[node] = name
    return result


def _is_env_helper(node):
    """True for ``subprocess_env()`` (plain or attribute form)."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == ENV_HELPER
    return isinstance(func, ast.Attribute) and func.attr == ENV_HELPER


def _inherits_process_environment(node):
    """True for env=None, env=os.environ or a bare ``environ`` name."""
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return _root_name(node) == "os"
    return isinstance(node, ast.Name) and node.id == "environ"


def _env_violation(record):
    if record["env"] is None:
        return "spawns a child without env="
    if record["inherits"]:
        return "spawns a child with the server environment"
    if not record["helper"]:
        return "env= is not subprocess_env()"
    return None


def _scan_source(source, relative):
    tree = ast.parse(source)
    origins = _import_origins(tree)
    enclosing = _enclosing_function_map(tree)
    records = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        kind = None
        if isinstance(func, ast.Attribute) and func.attr in SUBPROCESS_FUNCS:
            if _root_name(func) in origins:
                kind = func.attr
        elif isinstance(func, ast.Name) and func.id in origins:
            imported = origins[func.id][1] or func.id
            if imported in SUBPROCESS_FUNCS:
                kind = imported
        if kind is None:
            # A launch can also be *handed* to a helper as a callable, e.g.
            # ``asyncio.to_thread(subprocess.run, cmd, ..., env=subprocess_env())``:
            # the environment is then a keyword on that outer call. Count it, or
            # moving a launch off the event loop would drop it from the ratchet.
            for arg in node.args:
                if (
                    isinstance(arg, ast.Attribute)
                    and arg.attr in SUBPROCESS_FUNCS
                    and _root_name(arg) in origins
                ):
                    kind = arg.attr
                    break
                if isinstance(arg, ast.Name) and arg.id in origins:
                    imported = origins[arg.id][1] or arg.id
                    if imported in SUBPROCESS_FUNCS:
                        kind = imported
                        break
            if kind is None:
                continue
        env = next((kw.value for kw in node.keywords if kw.arg == "env"), None)
        records.append(
            {
                "relative": relative,
                "lineno": node.lineno,
                "function": enclosing[node],
                "kind": kind,
                "env": env,
                "inherits": env is not None and _inherits_process_environment(env),
                "helper": env is not None and _is_env_helper(env),
            }
        )
    return records


def _scan_tree():
    records = []
    for directory, dirs, files in os.walk(SRC):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for filename in sorted(files):
            if not filename.endswith(".py"):
                continue
            path = Path(directory) / filename
            if os.sep + "tests" + os.sep in str(path):
                continue
            text = path.read_text(encoding="utf-8")
            if "subprocess" not in text:
                continue
            try:
                records.extend(_scan_source(text, str(path.relative_to(ROOT))))
            except SyntaxError:
                continue
    return records


_RECORDS = _scan_tree()


def test_detector_flags_missing_inherited_and_foreign_env_but_accepts_helper():
    good = (
        "import subprocess\n"
        "from src.utils.subprocess_env import subprocess_env\n"
        "def f(cmd):\n"
        "    return subprocess.run(cmd, timeout=1, env=subprocess_env())\n"
    )
    records = _scan_source(good, "x.py")
    assert len(records) == 1 and _env_violation(records[0]) is None

    missing = _scan_source(
        "import subprocess\ndef f(cmd):\n    return subprocess.run(cmd, timeout=1)\n",
        "x.py",
    )
    assert len(missing) == 1 and _env_violation(missing[0])

    inherited = _scan_source(
        "import os\nimport subprocess\n"
        "def f(cmd):\n    return subprocess.run(cmd, timeout=1, env=os.environ)\n",
        "x.py",
    )
    assert len(inherited) == 1 and _env_violation(inherited[0])

    none = _scan_source(
        "import subprocess\n"
        "def f(cmd):\n    return subprocess.run(cmd, timeout=1, env=None)\n",
        "x.py",
    )
    assert len(none) == 1 and _env_violation(none[0])

    foreign = _scan_source(
        "import subprocess\n"
        "def f(cmd, env):\n    return subprocess.run(cmd, timeout=1, env=env)\n",
        "x.py",
    )
    assert len(foreign) == 1 and _env_violation(foreign[0])


def test_scan_is_not_vacuous():
    # Six launches today; the floor exists so an over-filtered scanner cannot
    # pass this file vacuously.
    assert len(_RECORDS) >= 6, f"only {len(_RECORDS)} process launches discovered"
    assert all(record["helper"] for record in _RECORDS)


def test_every_child_process_gets_the_allowlisted_environment():
    offenders = [
        f"{r['relative']}:{r['lineno']} in {r['function']}: {reason}"
        for r in _RECORDS
        for reason in [_env_violation(r)]
        if reason
    ]
    assert not offenders, (
        "Process launches without subprocess_env():\n  "
        + "\n  ".join(sorted(offenders))
    )
