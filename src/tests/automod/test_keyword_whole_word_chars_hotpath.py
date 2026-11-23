"""Guard: whole-word keyword matching must not rebuild its word-char set per call.

``KeywordRule._contains_whole_word`` is invoked once per configured keyword for
every scanned message. The set of ASCII word characters it consults is a pure
invariant, so rebuilding it with ``set(...)`` inside the call is pure overhead.
These tests pin both the unchanged boundary semantics (fail-closed) and the
absence of a per-call set constructor.
"""

import builtins

from src.core.automod.rules import keyword as keyword_mod
from src.core.automod.rules.keyword import KeywordRule


def test_whole_word_boundary_semantics_unchanged():
    """Non-word characters delimit a match; word characters do not."""
    fn = KeywordRule._contains_whole_word
    # self is unused by the helper, so the unbound call keeps this test narrow.
    assert fn(None, "this badword here", "badword") is True
    assert fn(None, "badword!", "badword") is True
    assert fn(None, "x.badword.y", "badword") is True
    assert fn(None, "thisbadwordhere", "badword") is False
    assert fn(None, "badword_here", "badword") is False
    assert fn(None, "badword2", "badword") is False
    assert fn(None, "Abadword", "badword") is False


def test_word_chars_is_a_module_level_frozenset():
    """The invariant vocabulary is built once at import, not per call."""
    chars = keyword_mod._WHOLE_WORD_CHARS
    assert isinstance(chars, frozenset)
    assert chars == frozenset(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
    )


def test_contains_whole_word_does_not_construct_a_set_per_call():
    """No ``set(...)`` constructor may run on the whole-word hot path."""
    real_set = builtins.set
    calls = []

    def counting_set(*args, **kwargs):
        calls.append(1)
        return real_set(*args, **kwargs)

    fn = KeywordRule._contains_whole_word
    builtins.set = counting_set
    try:
        results = [fn(None, "alpha badword omega", "badword") for _ in range(5)]
    finally:
        builtins.set = real_set

    assert all(results)
    assert not calls, f"per-call set() construction in hot path: {len(calls)} calls"
