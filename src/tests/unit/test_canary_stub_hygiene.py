"""Meta-guard: canary stub imports must not shadow the real ``src`` tree.

Several security canaries load one real route module without the full app
import: they seed hand-built ``src`` / ``src.api`` / ``src.api.routes`` packages
into ``sys.modules`` so the module under test resolves through them. Pytest
imports every collected module before any test runs, so a stub left behind
shadows the real package for the rest of the worker -- ``from .avatars import
router`` inside ``create_api_router`` then raises ``cannot import name
'router' ... (unknown location)`` and every later test that builds the app
errors at setup.

A stub is identifiable by shape: it is a ``ModuleType`` with a ``__path__`` and
no ``__file__``. The real packages always carry ``__file__``.
"""

import ast
import importlib.util
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parents[1]
_SEC255 = "test_avatar_icon_delete_error_no_internal_disclosure_sec255.py"
_SEC249 = "test_cors_media_origin_allowlist_sec249.py"
_SEC243 = "test_docs_html_response_nosniff_sec243.py"


def _is_stub(module) -> bool:
    # A namespace package also lacks ``__file__`` but carries a spec; only a
    # hand-built ``types.ModuleType`` has neither.
    return (
        module is not None
        and getattr(module, "__file__", None) is None
        and getattr(module, "__spec__", None) is None
    )


def _src_tree() -> dict[str, int]:
    return {
        name: id(module)
        for name, module in list(sys.modules.items())
        if name == "src" or name.startswith("src.")
    }


def _is_sys_modules(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "modules"
        and isinstance(node.value, ast.Name)
        and node.value.id == "sys"
    )


def _mutates_sys_modules(stmt: ast.stmt) -> bool:
    def targets(node: ast.AST) -> bool:
        return isinstance(node, ast.Subscript) and _is_sys_modules(node.value)

    if isinstance(stmt, ast.Assign):
        return any(targets(target) for target in stmt.targets)
    if isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
        return targets(stmt.target)
    if isinstance(stmt, ast.Delete):
        return any(targets(target) for target in stmt.targets)
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        func = stmt.value.func
        return (
            isinstance(func, ast.Attribute)
            and func.attr in {"update", "setdefault", "pop", "popitem", "clear"}
            and _is_sys_modules(func.value)
        )
    return False


def _guards_sys_modules(item: ast.withitem) -> bool:
    """True for ``with patch.dict(sys.modules, ...)`` and its spellings."""
    expr = item.context_expr
    if not isinstance(expr, ast.Call) or not expr.args:
        return False
    func = expr.func
    if not (isinstance(func, ast.Attribute) and func.attr == "dict"):
        return False
    owner = func.value
    is_patch = (isinstance(owner, ast.Name) and owner.id == "patch") or (
        isinstance(owner, ast.Attribute) and owner.attr == "patch"
    )
    return is_patch and _is_sys_modules(expr.args[0])


def _module_level_writes(body: list[ast.stmt]) -> list[int]:
    """Lines that mutate ``sys.modules`` outside a function or patch.dict."""
    found: list[int] = []

    def walk(statements):
        for stmt in statements:
            if isinstance(
                stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
            ):
                continue
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                if not any(_guards_sys_modules(item) for item in stmt.items):
                    walk(stmt.body)
                continue
            if isinstance(stmt, ast.Try):
                walk(stmt.body)
                walk(stmt.orelse)
                walk(stmt.finalbody)
                for handler in stmt.handlers:
                    walk(handler.body)
                continue
            if isinstance(stmt, ast.If):
                walk(stmt.body)
                walk(stmt.orelse)
                continue
            if _mutates_sys_modules(stmt):
                found.append(stmt.lineno)

    walk(body)
    return found


def _import_time_writes(path: Path) -> list[int]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return _module_level_writes(tree.body)


def test_import_time_sys_modules_writes_are_patch_guarded():
    """Pytest imports every test module before any test runs, so a stub added
    at module scope is installed for the whole worker unless the import is
    wrapped in ``patch.dict(sys.modules, ...)``, which restores the mapping.
    """
    offenders = {}
    for path in sorted(_TESTS.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "sys.modules" not in text:
            continue
        lines = _import_time_writes(path)
        if lines:
            offenders[path.relative_to(_TESTS).as_posix()] = lines
    assert offenders == {}, (
        "module-level sys.modules writes are installed before every test in this "
        f"worker: {offenders}. Wrap the import in patch.dict(sys.modules, ...)."
    )


def test_the_import_time_guard_catches_an_unguarded_write(tmp_path):
    bad = tmp_path / "test_bad.py"
    bad.write_text("import sys\n\nsys.modules['stub'] = object()\n", encoding="utf-8")
    assert _import_time_writes(bad) == [3]


def test_the_import_time_guard_allows_a_patch_dict_block(tmp_path):
    good = tmp_path / "test_good.py"
    good.write_text(
        "import sys\nfrom unittest.mock import patch\n\n"
        "with patch.dict(sys.modules, {'stub': object()}):\n"
        "    import stub  # noqa: F401\n",
        encoding="utf-8",
    )
    assert _import_time_writes(good) == []


def test_no_stub_package_shadows_the_src_tree():
    offenders = sorted(
        name
        for name, module in list(sys.modules.items())
        if (name == "src" or name.startswith("src.")) and _is_stub(module)
    )
    assert offenders == [], (
        "hand-built stub packages left in sys.modules shadow the real tree for "
        f"every later test in this worker: {offenders}"
    )


@pytest.mark.parametrize(
    "canary",
    [
        (_TESTS / "security" / _SEC255),
        (_TESTS / "security" / _SEC249),
        (_TESTS / "unit" / _SEC243),
    ],
)
def test_canary_reimport_leaves_the_real_modules_in_place(canary):
    """Re-running a canary's module body must not replace a loaded package."""
    path = canary
    before = _src_tree()
    spec = importlib.util.spec_from_file_location(f"_canary_probe_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    after = _src_tree()

    replaced = sorted(
        name for name in before if name in after and before[name] != after[name]
    )
    assert replaced == [], f"{path.name} replaced {replaced} on re-import"
    assert not _is_stub(sys.modules.get("src.api")), (
        f"{path.name} left a stub src.api in sys.modules"
    )

    routes = sys.modules.get("src.api.routes.avatars.routes")
    if routes is not None:
        # The handler each later test patches must be the same module object.
        assert sys.modules["src.api.routes.avatars.routes"] is routes
