"""The evaluator memo must key on the cycle (``seen``) entry context.

``FormulaEvaluator`` memoizes per (sheet, row, column, formula, entry
depth, entry dependency count).  That is still incomplete: the outcome
also depends on which cells are already on the ``seen`` ancestor chain,
because reaching a cell in ``seen`` answers ``#CYCLE!`` and an
error-tolerant function such as ``IFERROR`` can turn that truncation
into a plain value.  The same cell reached at the same depth and
dependency count under a different ancestor chain can therefore have
a different correct answer, and a reused evaluator must not serve the
first chain's answer to the second.

Cells (sheet ``S``)::

    A1 = IFERROR(A2, 7)   # P
    A2 = A1+1             # C
    A3 = A2+1             # X

Fresh evaluators give P=7 (C cycles back to P, IFERROR recovers),
C=8 (P recovers to 7 through the cycle, then +1) and X=9.  On a reused
evaluator the depth/dependency-only memo instead poisoned whichever
cell was asked second: P first cached C=#CYCLE! at (depth 1, used 2),
which X then inherited; X first cached C=8 at the same key, which P
then inherited as IFERROR(8, 7)=8.
"""

from src.core.suite.sum.formulas import FormulaEvaluator

_CELLS = {
    ("S", 0, 0): {"value_type": "formula", "value": None, "formula": "IFERROR(A2,7)"},
    ("S", 1, 0): {"value_type": "formula", "value": None, "formula": "A1+1"},
    ("S", 2, 0): {"value_type": "formula", "value": None, "formula": "A2+1"},
}


def _resolver(sheet, row, column):
    return _CELLS.get((str(sheet), int(row), int(column)))


def test_cycle_tainted_result_does_not_poison_other_root_at_same_depth():
    evaluator = FormulaEvaluator(_resolver)
    # P first: C is reached with P on the seen chain and cycles.
    assert evaluator.evaluate_cell("S", 0, 0, "IFERROR(A2,7)") == 7.0
    # X reaches C at the same depth/dependency count but with X, not P,
    # on the seen chain: C legitimately recovers through P's IFERROR.
    assert evaluator.evaluate_cell("S", 2, 0, "A2+1") == 9.0
    assert evaluator.evaluate_cell("S", 0, 0, "IFERROR(A2,7)") == 7.0


def test_recovered_result_does_not_poison_cycle_root_at_same_depth():
    evaluator = FormulaEvaluator(_resolver)
    # X first: C is reached with X on the seen chain and recovers to 8.
    assert evaluator.evaluate_cell("S", 2, 0, "A2+1") == 9.0
    # P reaches C at the same depth/dependency count but with P on the
    # seen chain: C cycles, so P's IFERROR still answers 7, not 8.
    assert evaluator.evaluate_cell("S", 0, 0, "IFERROR(A2,7)") == 7.0
    assert evaluator.evaluate_cell("S", 2, 0, "A2+1") == 9.0


def test_reused_evaluator_matches_fresh_evaluator_for_every_cell():
    evaluator = FormulaEvaluator(_resolver)
    reused = [
        evaluator.evaluate_cell("S", 0, 0, "IFERROR(A2,7)"),
        evaluator.evaluate_cell("S", 1, 0, "A1+1"),
        evaluator.evaluate_cell("S", 2, 0, "A2+1"),
        evaluator.evaluate_cell("S", 0, 0, "IFERROR(A2,7)"),
        evaluator.evaluate_cell("S", 2, 0, "A2+1"),
    ]
    fresh = [
        FormulaEvaluator(_resolver).evaluate_cell("S", 0, 0, "IFERROR(A2,7)"),
        FormulaEvaluator(_resolver).evaluate_cell("S", 1, 0, "A1+1"),
        FormulaEvaluator(_resolver).evaluate_cell("S", 2, 0, "A2+1"),
    ]
    assert reused == [fresh[0], fresh[1], fresh[2], fresh[0], fresh[2]]
