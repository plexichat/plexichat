"""Embed content sanitization uses a module-level precompiled whitespace regex.

``sanitize_content`` runs for every embed field of every message that carries
an embed (title, description, footer, author, fields, ...). It used to call
``re.sub`` with the literal ``\\s+`` pattern on each call, paying ``re``'s
internal cache lookup every time even though the pattern is a constant. The
pattern is now compiled once at import, next to the other matcher constants.
These tests pin the behaviour deterministically (call counts and structure
rather than flaky wall-clock numbers), so a regression back to the per-call
form fails loudly.
"""

import re
from unittest.mock import patch

import pytest

from src.core.embeds.exceptions import EmbedSanitizationError
from src.core.embeds.validator import content as ec

pytestmark = [pytest.mark.unit]

_WS_SRC = r"\s+"


def test_sanitize_content_does_not_re_sub_whitespace_literal():
    """Before the fix this failed: re.sub(literal) was called per field."""
    real_sub = ec.re.sub
    calls = []

    def counting_sub(pattern, *args, **kwargs):
        if isinstance(pattern, str) and pattern == _WS_SRC:
            calls.append(pattern)
        return real_sub(pattern, *args, **kwargs)

    with patch.object(ec.re, "sub", counting_sub):
        for _ in range(100):
            ec.sanitize_content("hello   world", "description")
            ec.sanitize_content("a\u200bb\tc", "title")

    assert calls == [], (
        f"whitespace regex re-subbed {len(calls)} times in "
        "sanitize_content; it must be a module-level precompiled constant"
    )


def test_sanitize_content_behavior_preserved():
    # Benign text is returned verbatim, including invisible Unicode.
    assert ec.sanitize_content("Hello   world!", "title") == "Hello   world!"
    assert (
        ec.sanitize_content("emoji \u200d sequence", "title") == "emoji \u200d sequence"
    )
    assert ec.sanitize_content("", "title") == ""

    # Obfuscated dangerous payloads are still rejected via the squashed form.
    with pytest.raises(EmbedSanitizationError):
        ec.sanitize_content("<scr\u200bipt>alert(1)</script>", "content")
    with pytest.raises(EmbedSanitizationError):
        ec.sanitize_content("java\u200bscript:alert(1)", "content")


def test_whitespace_regex_is_module_level_compiled_constant():
    assert isinstance(ec._WHITESPACE_RE, re.Pattern)
    assert ec._WHITESPACE_RE.pattern == _WS_SRC
