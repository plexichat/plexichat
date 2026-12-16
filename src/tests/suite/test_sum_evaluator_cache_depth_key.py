"""The evaluator memo must key on the complete evaluation context.

``FormulaEvaluator`` memoizes results per (sheet, row, column, formula),
but the outcome of an evaluation also depends on the depth at which the
cell was reached and on how much of the dependency budget earlier
siblings consumed: past ``MAX_CALL_DEPTH`` a cell answers ``#CYCLE!``
from truncation alone. Caching that truncated answer under the bare
identity poisoned later evaluations of the same cell on a reused
evaluator -- evaluating a chain root first made a downstream cell that
fits the depth bound answer ``#CYCLE!`` for the rest of the viewport
read, and evaluating the downstream cell first let the root escape its
depth bound. The memo key must carry the entry depth and dependency
count so each cell's answer is independent of evaluation order.
"""

from src.core.suite.sum.formulas import MAX_CALL_DEPTH, FormulaEvaluator


def _chain_resolver(length):
    """Cells A1..A{length} each ``+1`` over the next; the last is plain 1.

    Row ``i`` (0-based) holds formula ``A{i+2}+1``, so evaluating row 50
    of a ``MAX_CALL_DEPTH + 10`` chain needs ~60 nested evaluations and
    yields 61, while evaluating row 0 exceeds the depth bound.
    """
    cells = {}
    for i in range(length):
        cells[("S", i, 0)] = {
            "value_type": "formula",
            "value": None,
            "formula": f"A{i + 2}+1",
        }
    cells[("S", length, 0)] = {"value_type": "number", "value": 1, "formula": None}

    def resolver(sheet, row, column):
        return cells.get((str(sheet), int(row), int(column)))

    return resolver


def test_depth_truncated_result_does_not_poison_downstream_cell():
    evaluator = FormulaEvaluator(_chain_resolver(MAX_CALL_DEPTH + 10))
    # Root first: the chain is too deep from here, so this is #CYCLE!...
    assert evaluator.evaluate_cell("S", 0, 0, "A2+1") == "#CYCLE!"
    # ...but the downstream cell fits the bound from its own root and
    # must not inherit the root's truncated answer from the memo.
    assert evaluator.evaluate_cell("S", 50, 0, "A52+1") == 61.0


def test_evaluation_order_does_not_change_any_cells_answer():
    evaluator = FormulaEvaluator(_chain_resolver(MAX_CALL_DEPTH + 10))
    # Downstream first caches its (valid) value...
    assert evaluator.evaluate_cell("S", 50, 0, "A52+1") == 61.0
    # ...which must not leak into the root's evaluation at a different
    # entry depth and quietly lift the root past the depth bound.
    assert evaluator.evaluate_cell("S", 0, 0, "A2+1") == "#CYCLE!"
    # And the downstream answer is still the valid one afterwards.
    assert evaluator.evaluate_cell("S", 50, 0, "A52+1") == 61.0


def test_cycle_detection_still_uses_depth_independent_identity():
    cells = {
        ("S", 0, 0): {"value_type": "formula", "value": None, "formula": "A2"},
        ("S", 1, 0): {"value_type": "formula", "value": None, "formula": "A1"},
        ("S", 2, 0): {"value_type": "formula", "value": None, "formula": "A3+1"},
    }

    def resolver(sheet, row, column):
        return cells.get((str(sheet), int(row), int(column)))

    evaluator = FormulaEvaluator(resolver)
    assert evaluator.evaluate_cell("S", 0, 0, "A2") == "#CYCLE!"
    assert evaluator.evaluate_cell("S", 1, 0, "A1") == "#CYCLE!"
    assert evaluator.evaluate_cell("S", 2, 0, "A3+1") == "#CYCLE!"
    # Repeating the mutual cycle on the same evaluator still cycles.
    assert evaluator.evaluate_cell("S", 0, 0, "A2") == "#CYCLE!"
