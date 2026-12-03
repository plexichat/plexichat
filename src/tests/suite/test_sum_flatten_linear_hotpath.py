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
# 4x the input must not cost more than ~8x the time: a deque flatten is linear
# (about 4x), while pop(0)/[0:0] shifting is quadratic (about 16x).  A ratio
# survives a loaded worker, where an absolute microsecond budget did not --
# GC and CPU-frequency noise moved the same linear loop between 1ms and 42ms.
MAX_RATIO = 8.0
REPEATS = 3


def _wide_range(n: int):
    # n single-cell sub-ranges: maximises both the pop(0) shift and the
    # [0:0] prepend on every iteration of the old loop.
    return [[1] for _ in range(n)]


def _cost(flatten, n: int) -> float:
    """Best-of-three CPU cost, so one GC pause cannot decide the verdict."""
    best = float("inf")
    for _ in range(REPEATS):
        value = _wide_range(n)
        start = time.process_time()
        with pytest.raises(ValueError):
            flatten(value)
        best = min(best, time.process_time() - start)
    return best


@pytest.mark.parametrize(
    "flatten", [_scalarize, _to_number], ids=["scalarize", "to_number"]
)
def test_range_flatten_is_linear_not_quadratic(flatten):
    # Non-vacuity: a multi-cell range must be fully flattened into #VALUE!,
    # so an early bail-out cannot pass this test by accident.
    with pytest.raises(ValueError) as exc:
        flatten(_wide_range(N))
    assert str(exc.value) == VALUE_ERROR

    small = _cost(flatten, N)
    large = _cost(flatten, 4 * N)
    ratio = large / max(small, 1e-6)
    assert ratio < MAX_RATIO, (
        f"{flatten.__name__} scaled {ratio:.1f}x for 4x the cells "
        f"({small:.4f}s -> {large:.4f}s); pop(0)/[0:0] shifting is O(n^2)"
    )
