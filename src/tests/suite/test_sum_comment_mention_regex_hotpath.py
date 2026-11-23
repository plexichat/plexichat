"""Guard: per-comment mention parsing must not re-submit a literal regex.

``SumManagerBase._extract_mentions`` runs once for every workbook comment that
carries a body. It used to call ``re.findall`` with the same literal pattern
string on each call, paying ``re``'s module-level cache lookup every time. The
pattern is a pure invariant, so it belongs in a module-level compiled constant.

The tests pin this deterministically by counting ``re.findall`` calls with the
literal source string (call counts, not flaky wall-clock thresholds), so a
regression back to the per-call form fails loudly.
"""

import re
from unittest.mock import patch

import pytest

from src.core.suite.sum import manager_base as mb
from src.core.suite.sum.manager_base import SumManagerBase

pytestmark = [pytest.mark.unit]

_MENTION_SRC = r"@([A-Za-z0-9_.-]{2,32})"


def test_extract_mentions_does_not_call_re_findall_on_hot_path():
    """Before the fix this failed: re.findall(literal) was called per comment."""
    real_findall = re.findall
    calls = []

    def counting(pattern, *args, **kwargs):
        if isinstance(pattern, str) and pattern == _MENTION_SRC:
            calls.append(pattern)
        return real_findall(pattern, *args, **kwargs)

    with patch.object(mb.re, "findall", counting):
        results = [
            SumManagerBase._extract_mentions("hi @alice and @bob_99 ok")
            for _ in range(100)
        ]

    assert all(r == ["alice", "bob_99"] for r in results)
    assert calls == [], (
        f"mention regex re-submitted to re.findall {len(calls)} times on the hot path; "
        "it must be a module-level compiled constant"
    )


def test_mention_pattern_is_a_module_level_compiled_constant():
    """The invariant is compiled once at import (fails before the fix)."""
    assert isinstance(mb._MENTION_RE, re.Pattern)
    assert mb._MENTION_RE.pattern == _MENTION_SRC


def test_extract_mentions_behavior_preserved():
    """Hoisting must not change any matching semantics."""
    fn = SumManagerBase._extract_mentions

    assert fn(None) == []
    assert fn("") == []
    assert fn(12345) == []  # str() of a non-string has no '@'
    assert fn("@a @ab @alice_1 @bob-x @carol.y") == [
        "ab",
        "alice_1",
        "bob-x",
        "carol.y",
    ]
    # Greedy {2,32} still caps a longer username token at 32 characters.
    long_name = "a" * 35
    assert fn("@" + long_name) == [long_name[:32]]
