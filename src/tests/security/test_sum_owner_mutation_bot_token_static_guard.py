"""Static guard: every owner-scoped PlexiSum WRITE route must reject bot tokens.

A bot token's ``user_id`` is its human owner (the bot's own id lives in
``account_id``). Every PlexiSum manager method authorizes on ``user_id``, so an
ungated WRITE route lets a leaked bot credential create/delete workbooks, mutate
cells, rewrite grants, snapshots, presence, and so on *as the owner*.

Sibling mutations (files.py, xlsx.py, operations.apply_operation / sort_range,
sheets.py) already carry ``require_user_token(current_user)``. This guard pins
the complete set of owner-scoped mutation handlers in the route package with a
single explicit registry, checks each one structurally via AST, and fails when a
new WRITE route is added without either a gate or a registry update.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.security]

SUM_DIR = Path(__file__).resolve().parents[2] / "api" / "routes" / "suite" / "sum"

# Every owner-scoped mutation handler in the PlexiSum route package. Keep this
# list exhaustive: the structural completeness test below derives the same set
# from @router.post/patch/put/delete decorators and requires exact equality.
OWNER_MUTATION_HANDLERS: dict[str, tuple[str, ...]] = {
    "workbooks.py": (
        "create_workbook",
        "create_from_template",
        "set_pinned",
        "set_template",
        "delete_workbook",
        "restore_workbook",
    ),
    "sheets.py": ("create_sheet", "rename_sheet", "delete_sheet"),
    "comments.py": ("add_comment", "resolve_comment", "delete_comment"),
    "grants.py": (
        "grant_workbook",
        "revoke_grant",
        "set_range_permission",
        "remove_range_permission",
    ),
    "features.py": ("create_feature", "update_feature", "delete_feature"),
    "validations.py": (
        "set_validation",
        "delete_validation",
        "set_conditional_format",
        "delete_conditional_format",
    ),
    "snapshots.py": ("create_snapshot", "restore_snapshot"),
    "presence.py": ("set_presence", "set_freeze"),
    "operations.py": ("apply_operation", "sort_range"),
    "files.py": ("upload_file", "import_csv"),
    "xlsx.py": ("import_xlsx",),
}

_WRITE_METHODS = frozenset({"post", "patch", "put", "delete"})
_GATE = "require_user_token"


def _tree(module: str) -> ast.Module:
    return ast.parse((SUM_DIR / module).read_text())


def _handlers(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _write_handlers(tree: ast.Module) -> set[str]:
    found = set()
    for fn in _handlers(tree).values():
        for dec in fn.decorator_list:
            if (
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Attribute)
                and dec.func.attr.lower() in _WRITE_METHODS
            ):
                found.add(fn.name)
    return found


def _gate_calls(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.Call]:
    return [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == _GATE
        and any(
            isinstance(arg, ast.Name) and arg.id == "current_user" for arg in node.args
        )
    ]


def test_registry_covers_every_write_route():
    """Non-vacuity: the registry is the whole WRITE surface, not a subset."""
    derived = {
        (path.name, handler)
        for path in SUM_DIR.glob("*.py")
        if path.name != "__init__.py"
        for handler in _write_handlers(_tree(path.name))
    }
    declared = {
        (module, handler)
        for module, handlers in OWNER_MUTATION_HANDLERS.items()
        for handler in handlers
    }
    assert derived == declared, (
        f"undeclared WRITE routes: {sorted(derived - declared)}; "
        f"stale registry entries: {sorted(declared - derived)}"
    )
    assert len(declared) >= 30, "registry shrank to a vacuous subset"


@pytest.mark.parametrize(
    "module,handler",
    [
        (module, handler)
        for module, handlers in OWNER_MUTATION_HANDLERS.items()
        for handler in handlers
    ],
)
def test_owner_mutation_rejects_bot_tokens(module, handler):
    fn = _handlers(_tree(module))[handler]
    gates = _gate_calls(fn)
    assert gates, (
        f"{module}:{handler} is an owner-scoped WRITE authorized on "
        f"current_user.user_id; add require_user_token(current_user)"
    )
    # The gate must be a statement in the handler itself, not only in a helper.
    assert any(
        g.lineno >= fn.lineno and g.end_lineno <= (fn.end_lineno or 0) for g in gates
    )


def test_checker_detects_a_removed_gate():
    """Non-vacuity: an ungated copy of a real handler is flagged by the checker."""
    module, handler = "workbooks.py", "create_workbook"
    tree = _tree(module)
    fn = _handlers(tree)[handler]
    assert _gate_calls(fn), f"precondition: {module}:{handler} must be gated"

    lines = (SUM_DIR / module).read_text().splitlines(keepends=True)
    for gate in _gate_calls(fn):
        for lineno in range(gate.lineno, (gate.end_lineno or gate.lineno) + 1):
            lines[lineno - 1] = ""
    stripped = ast.parse("".join(lines))
    assert not _gate_calls(_handlers(stripped)[handler]), (
        "gate removal was not detected"
    )
