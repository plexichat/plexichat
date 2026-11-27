"""COUNTIF/SUMIF wildcard criteria must not compile into a backtracking regex.

A workbook cell formula is user-authored content. A criterion such as
``COUNTIF(A1, "*a*a*a*a*a*a*a*a*a*a*a*b")`` together with a long text cell used
to be translated to ``.*a.*a...b`` and run with ``re.fullmatch``; the engine
explored exponentially many splits of a run of ``a`` characters before failing
on the trailing ``b``. Keep the wildcard matcher linear in its inputs.
"""

import time

from src.core.suite.sum._formula_shared import _wildcard_match

_OFFENDING_PATTERN = "*a" * 11 + "*b"
_OFFENDING_VALUE = "a" * 30


def test_wildcard_criteria_pattern_is_bounded() -> None:
    started = time.monotonic()
    assert _wildcard_match(_OFFENDING_PATTERN, _OFFENDING_VALUE) is False
    assert time.monotonic() - started < 1.0


def test_wildcard_pattern_still_matches_long_positive_cases() -> None:
    assert _wildcard_match(_OFFENDING_PATTERN, "a" * 11 + "b") is True


def test_wildcard_semantics_unchanged() -> None:
    assert _wildcard_match("tw*", "two") is True
    assert _wildcard_match("T*", "three") is True
    assert _wildcard_match("t?o", "two") is True
    assert _wildcard_match("*o*", "two") is True
    assert _wildcard_match("tw~*", "tw*") is True
    assert _wildcard_match("tw~*", "two") is False
    assert _wildcard_match("t~?o", "t?o") is True
