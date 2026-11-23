"""Guard: CSV value classification must not re-submit a literal regex.

``_classify_csv_value`` runs once for every non-empty cell of a PlexiSum CSV
import (a nested loop over up to ``MAX_CSV_ROWS`` x ``MAX_CSV_COLUMNS``). It used
to call ``re.match`` with the same literal numeric pattern on every cell, paying
``re``'s module-level cache lookup thousands of times per import. The pattern is
a pure invariant, so it belongs in a module-level compiled constant.

The tests pin this by counting ``re.match`` calls with the literal source string
(call counts, not flaky wall-clock thresholds), so a regression back to the
per-call form fails loudly.
"""

import re
from unittest.mock import patch

import pytest

from src.core.suite.sum import _shared as shared
from src.core.suite.sum._shared import _classify_csv_value

pytestmark = [pytest.mark.unit]

_CSV_NUM_SRC = r"^-?[0-9]+(\.[0-9]+)?\Z"


def test_classify_csv_value_does_not_call_re_match_on_hot_path():
    """Before the fix this failed: re.match(literal) was called per cell."""
    real_match = re.match
    calls = []

    def counting(pattern, *args, **kwargs):
        if isinstance(pattern, str) and pattern == _CSV_NUM_SRC:
            calls.append(pattern)
        return real_match(pattern, *args, **kwargs)

    values = ("1", "-2", "3.5", "hello", "0007", "abc.def", " ", "42")
    with patch.object(shared.re, "match", counting):
        results = [
            _classify_csv_value(row, col, value)
            for value in values
            for row, col in ((0, 0),) * 20
        ]

    assert all(r["row"] == 0 and r["column"] == 0 for r in results)
    assert calls == [], (
        f"CSV numeric regex re-submitted to re.match {len(calls)} times on the hot "
        "path; it must be a module-level compiled constant"
    )


def test_csv_number_pattern_is_a_module_level_compiled_constant():
    """The invariant is compiled once at import (fails before the fix)."""
    assert isinstance(shared._CSV_NUMBER_RE, re.Pattern)
    assert shared._CSV_NUMBER_RE.pattern == _CSV_NUM_SRC


def test_classify_csv_value_behavior_preserved():
    """Hoisting must not change any classification semantics."""

    def classify(value):
        cell = _classify_csv_value(2, 3, value)
        return cell["value_type"], cell["value"]

    assert classify("1") == ("number", 1.0)
    assert classify("-42") == ("number", -42.0)
    assert classify("3.14") == ("number", 3.14)
    assert classify("0007") == ("number", 7.0)
    assert classify(" 7 ") == ("number", 7.0)  # surrounding whitespace stripped
    assert classify("0") == ("number", 0.0)
    # Patterns the ASCII-only numeric regex deliberately rejects stay text.
    assert classify("hello") == ("text", "hello")
    assert classify("1e5") == ("text", "1e5")  # exponent not accepted
    assert classify("+5") == ("text", "+5")  # only a leading '-' is accepted
    assert classify(".5") == ("text", ".5")  # a leading digit is required
    assert classify("1.") == ("text", "1.")  # fractional digits are required
    assert classify("1.2.3") == ("text", "1.2.3")
    assert classify("٣") == ("text", "٣")  # non-ASCII digits stay text
    # TRUE/FALSE remain booleans, independent of the numeric pattern.
    assert classify("TRUE") == ("boolean", True)
    assert classify("FALSE") == ("boolean", False)
