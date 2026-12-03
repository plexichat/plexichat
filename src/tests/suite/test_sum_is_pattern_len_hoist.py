"""``_is_pattern`` sizes its input once per call, not once per scanned char.

``_is_pattern`` gates COUNTIF/SUMIF criteria and wildcard lookups, so it runs
once per criterion cell.  Its scan loop re-evaluated ``len(pattern)`` on every
iteration (and again in the escape look-ahead) even though ``pattern`` is only
read inside the function.  The length is now hoisted into a local; these tests
pin both the ``__len__`` call count and the returned values.
"""

from src.core.suite.sum._formula_shared import _is_pattern


class _CountingSequence:
    """Read-only sequence that records how many times it is sized."""

    def __init__(self, text: str) -> None:
        self._text = text
        self.len_calls = 0

    def __len__(self) -> int:
        self.len_calls += 1
        return len(self._text)

    def __getitem__(self, index: int) -> str:
        return self._text[index]


def test_is_pattern_sizes_input_once_on_escape_hit() -> None:
    seq = _CountingSequence("plain~*tail")
    assert _is_pattern(seq) is True
    assert seq.len_calls == 1


def test_is_pattern_sizes_input_once_on_wildcard_hit() -> None:
    seq = _CountingSequence("plain?tail")
    assert _is_pattern(seq) is True
    assert seq.len_calls == 1


def test_is_pattern_sizes_input_once_on_miss() -> None:
    seq = _CountingSequence("no wildcards here")
    assert _is_pattern(seq) is False
    assert seq.len_calls == 1


def test_is_pattern_values_unchanged() -> None:
    assert _is_pattern("tw*") is True
    assert _is_pattern("T?") is True
    assert _is_pattern("tw~*") is True
    assert _is_pattern("tw~?") is True
    assert _is_pattern("~~") is True
    assert _is_pattern("abc") is False
    assert _is_pattern("~x") is False
    assert _is_pattern("") is False
