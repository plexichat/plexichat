"""Regression: the ``has:`` prefix is loop-invariant in filter suggestions.

``QueryParser.get_filter_suggestions`` lowercases ``prefix = partial[4:]`` on
every iteration of the ``HAS_VALUES`` set even though neither the prefix nor
the set changes across the loop.  With N has-values that is N identical
``lower()`` calls per keystroke on the search-as-you-type path.

The counting string below propagates through the slice so the assertion pins
per-iteration vs per-call normalization of the prefix specifically.
"""

from typing import Dict

import pytest

from src.core.search.query.parser import HAS_VALUES, QueryParser


class _CountingStr(str):
    """A str that records ``lower()`` calls and keeps slicing countable."""

    def __new__(cls, value: str, counter: Dict[str, int]):
        obj = super().__new__(cls, value)
        obj._counter = counter
        return obj

    def __getitem__(self, key):
        return _CountingStr(super().__getitem__(key), self._counter)

    def lower(self):
        self._counter["lower"] += 1
        return super().lower()


@pytest.mark.search
def test_has_prefix_lowercased_once_per_call():
    """The prefix must be normalized once, not once per has-value."""
    parser = QueryParser()
    counter = {"lower": 0}
    spy = _CountingStr("has:link", counter)

    suggestions = parser.get_filter_suggestions(spy)

    assert "has:link" in suggestions
    # Before: partial.lower() once + prefix.lower() on every one of the
    #         HAS_VALUES iterations -> 1 + len(HAS_VALUES).
    # After:  partial.lower() once + one hoisted prefix.lower() -> 2.
    assert counter["lower"] == 2, (
        f"prefix.lower() reached {counter['lower']} calls for "
        f"{len(HAS_VALUES)} has-values; the loop-invariant should be "
        "normalized exactly once per call"
    )
