"""``compute_value``'s evaluator cache must key on the complete content.

The optional ``_evaluator_cache`` memoizes a ``FormulaEvaluator`` per
resolver so a caller evaluating many cells reuses one instance.  An
evaluator is built with the ``named_ranges`` mapping of its first call,
so a cache keyed only by ``id(resolver)`` silently serves the first
call's named ranges to later calls that pass a different mapping for
the same resolver: ``SALES`` kept resolving to ``A1`` after the caller
rebound it to ``A2``.  The key must carry the named-ranges content.
"""

from src.core.suite.sum.formulas import compute_value


def _resolver():
    cells = {
        ("1", 0, 0): {"value_type": "number", "value": 10, "formula": None},
        ("1", 1, 0): {"value_type": "number", "value": 5, "formula": None},
    }

    def resolver(sheet, row, col):
        return cells.get((str(sheet), int(row), int(col)))

    return resolver


def test_evaluator_cache_rebinds_named_range_for_same_resolver():
    resolver = _resolver()
    cache = {}
    first = compute_value(
        "formula",
        None,
        "SALES",
        resolver,
        sheet="1",
        named_ranges={"SALES": "A1"},
        _evaluator_cache=cache,
    )
    second = compute_value(
        "formula",
        None,
        "SALES",
        resolver,
        sheet="1",
        named_ranges={"SALES": "A2"},
        _evaluator_cache=cache,
    )
    assert first == 10
    assert second == 5
    # One evaluator per distinct named-range mapping, not one per resolver.
    assert len(cache) == 2


def test_evaluator_cache_reuses_evaluator_for_identical_named_ranges():
    resolver = _resolver()
    cache = {}
    for _ in range(2):
        result = compute_value(
            "formula",
            None,
            "SALES",
            resolver,
            sheet="1",
            named_ranges={"SALES": "A1"},
            _evaluator_cache=cache,
        )
        assert result == 10
    assert len(cache) == 1


def test_evaluator_cache_treats_missing_and_empty_named_ranges_alike():
    resolver = _resolver()
    cache = {}
    assert (
        compute_value(
            "formula", None, "A1", resolver, sheet="1", _evaluator_cache=cache
        )
        == 10
    )
    assert (
        compute_value(
            "formula",
            None,
            "A1",
            resolver,
            sheet="1",
            named_ranges={},
            _evaluator_cache=cache,
        )
        == 10
    )
    assert len(cache) == 1
