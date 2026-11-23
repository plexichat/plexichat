"""Scaling regression for the formula engine's nested-cell flatten hot path.

``_scalarize`` / ``_to_number`` flatten a range operand (which may be a
nested matrix of cells) before coercing it to a scalar.  Walking the work list
with ``list.pop(0)`` and ``list[0:0] = ...`` shifts every remaining element on
each iteration, making flattening O(n^2) in the number of cells.  Because every
formula evaluation scalarizes its range operands, a single wide range read made
this a concrete hot path rather than a theoretical one.

The regression uses a nested-single-cell range at n=10k, which exercises both
the pop-from-front and the prepend shift on every iteration.  A deque-based
flatten stays essentially flat; the shifting version is quadratic.
"""

import time

import pytest

from src.core.suite.sum._formula_shared import VALUE_ERROR, _scalarize, _to_number

N = 10_000
# The shifting loop costs ~70ms for this input at n=10k on this host, while the
# deque replacement is sub-millisecond.  A 20ms budget leaves a wide margin on
# both sides so the assertion is stable across machines.
BUDGET_S = 0.02


def _wide_range():
    # 10k single-cell sub-ranges: maximises both the pop(0) shift and the
    # [0:0] prepend on every iteration of the old loop.
    return [[1] for _ in range(N)]


@pytest.mark.parametrize(
    "flatten", [_scalarize, _to_number], ids=["scalarize", "to_number"]
)
def test_range_flatten_is_linear_not_quadratic(flatten):
    value = _wide_range()
    start = time.perf_counter()
    with pytest.raises(ValueError) as exc:
        flatten(value)
    elapsed = time.perf_counter() - start

    # Non-vacuity: a multi-cell range must be fully flattened into #VALUE!,
    # so an early bail-out cannot pass this test by accident.
    assert str(exc.value) == VALUE_ERROR

    assert elapsed < BUDGET_S, (
        f"{flatten.__name__} flattened {N} nested cells in {elapsed:.3f}s "
        f"(expected < {BUDGET_S}s; pop(0)/[0:0] shifting is O(n^2))"
    )
