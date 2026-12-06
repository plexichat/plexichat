"""Guard: SUM data-validation "list" membership must stay O(1) per cell.

``SumManagerFeatures._validate_cells`` runs before every cell write batch. For
a ``list`` rule it used to ask ``value in allowed`` and rebuild/scan
``[str(a) for a in allowed]`` *inside the per-cell loop*. A paste of n cells
against an n-entry allowlist therefore did O(n**2) membership work on a
request path. The fix precomputes the membership forms once per rule.

The AST guard reads the imported source and fails on the pre-fix shape: a
membership test inside the cell loop against the list produced by
``criteria.get("allowed", [])``. A non-vacuity case feeds the historical body
to the same evaluator. Bounded-work and behavioural tests pin that the number
of string conversions is per-rule (not per-cell) and that matching semantics
-- including cross-type equality -- are unchanged.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
from types import SimpleNamespace

import pytest

from src.core.suite.sum._shared import SumValidationError
from src.core.suite.sum.manager_features import SumManagerFeatures

pytestmark = pytest.mark.unit


def _allowed_membership_is_set_backed(source: str) -> bool:
    """True only when cell-loop membership uses precomputed sets, not the list."""
    tree = ast.parse(textwrap.dedent(source))
    fn = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "_validate_cells"
        ),
        None,
    )
    assert fn is not None, "_validate_cells not found in source"

    # Names bound to a set (set() or a set comprehension) anywhere in the fn.
    set_names: set[str] = set()
    # Names bound from a `.get(...)` call -- `allowed` in the historical shape.
    get_names: set[str] = set()
    for node in ast.walk(fn):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        target_names = [t.id for t in targets if isinstance(t, ast.Name)]
        if isinstance(value, ast.SetComp) or (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id == "set"
        ):
            set_names.update(target_names)
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
            if value.func.attr == "get":
                get_names.update(target_names)

    if not set_names:
        return False

    # Collect `in <Name>` targets inside the per-cell loop (iter `.items()`).
    cell_loop_targets: set[str] = set()
    for node in ast.walk(fn):
        if not isinstance(node, (ast.For, ast.AsyncFor)):
            continue
        if not (
            isinstance(node.iter, ast.Call)
            and isinstance(node.iter.func, ast.Attribute)
            and node.iter.func.attr == "items"
        ):
            continue
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Compare):
                continue
            for op, comparator in zip(sub.ops, sub.comparators):
                if isinstance(op, ast.In) and isinstance(comparator, ast.Name):
                    cell_loop_targets.add(comparator.id)

    # The fetched list must never be the membership target; a set must be.
    if cell_loop_targets & get_names:
        return False
    return bool(cell_loop_targets & set_names)


class _FakeResult:
    def __init__(self, rows):
        self._rows = list(rows)

    def fetchall(self):
        return self._rows


class _FakeConnection:
    def __init__(self, rule, existing=()):
        self._rule = rule
        self._existing = list(existing)

    def execute(self, statement, params=()):
        if "sum_validations" in statement:
            return _FakeResult([self._rule])
        return _FakeResult(self._existing)


def _rule(allowed_marker="ignored"):
    return {
        "row_start": 0,
        "row_end": 64,
        "column_start": 0,
        "column_end": 1,
        "allow_blank": 1,
        "message": "not allowed",
        "rule_type": "list",
        "criteria_json": allowed_marker,
    }


def _cells(values):
    return [
        {"row": i, "column": 0, "value_type": "value", "value": value}
        for i, value in enumerate(values)
    ]


def test_allowed_membership_is_set_backed():
    """Pre-fix: `value in allowed` inside the cell loop -> this assertion fails."""
    source = inspect.getsource(SumManagerFeatures._validate_cells)
    assert _allowed_membership_is_set_backed(source), (
        "_validate_cells still tests membership against the per-rule list "
        "`allowed` inside the cell loop; precompute a set once per rule"
    )


def test_guard_is_not_vacuous():
    """The exact historical shape must be rejected by the same evaluator."""
    historical = """
def _validate_cells(self, connection, sheet_id, cells):
    for rule in rules:
        for (row_index, column_index), cell in cell_map.items():
            value = cell.get("value")
            criteria = self._decode(rule["criteria_json"], {})
            allowed = criteria.get("allowed", [])
            allowed_strings = set()
            if not (value in allowed or str(value) in [str(a) for a in allowed]):
                raise SumValidationError("bad")
"""
    assert _allowed_membership_is_set_backed(historical) is False


def test_bounded_work_string_conversions_are_per_rule_not_per_cell():
    """A large allowlist must be stringified once per rule, not per cell."""
    conversions = [0]

    class Counted:
        def __init__(self, text):
            self.text = text

        def __str__(self):
            conversions[0] += 1
            return self.text

    size = 64
    allowed = [Counted(f"v{i:04d}") for i in range(size)]
    stub = SimpleNamespace(_decode=lambda _value, _default: {"allowed": allowed})
    conn = _FakeConnection(_rule())

    SumManagerFeatures._validate_cells(
        stub, conn, "1", _cells([f"v{i:04d}" for i in range(size)])
    )

    # Pre-fix: size * size (one full `[str(a) for a in allowed]` per cell).
    # Post-fix: `size` (one set built per rule).
    assert conversions[0] <= size + 2, (
        f"allowed values were stringified {conversions[0]} times for "
        f"{size} cells; expected ~{size} (per rule), not ~{size * size}"
    )


def test_validation_matching_semantics_unchanged():
    """Exact, string-form and cross-type matches all keep their old verdict."""
    allowed = ["alpha", "beta", 7, True]
    stub = SimpleNamespace(_decode=lambda _value, _default: {"allowed": allowed})

    # Exact match and string-form match are accepted.
    SumManagerFeatures._validate_cells(
        stub, _FakeConnection(_rule()), "1", _cells(["alpha", "7"])
    )
    # Cross-type Python equality (1 == True) is preserved by the value set.
    SumManagerFeatures._validate_cells(stub, _FakeConnection(_rule()), "1", _cells([1]))
    # A genuinely absent value still raises.
    with pytest.raises(SumValidationError):
        SumManagerFeatures._validate_cells(
            stub, _FakeConnection(_rule()), "1", _cells(["gamma"])
        )
