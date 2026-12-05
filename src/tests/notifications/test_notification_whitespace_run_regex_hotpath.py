"""The per-preview whitespace collapse uses a module-level precompiled regex.

``sanitize_notification_content`` runs on every notification read and write:
``row_to_notification`` calls it for every row in a feed/list fetch,
``truncate_content`` calls it on every notification creation, and automod
alerts call it directly (see the ``creator`` mixin). It used to call ``re.sub``
with the literal ``\\s{2,}`` pattern on each call, paying ``re``'s internal
cache lookup every time. The pattern is now compiled once at import. These
tests pin that behaviour deterministically (call counts and structure rather
than flaky wall-clock numbers), so a regression back to the per-call form
fails loudly.
"""

import re
from unittest.mock import patch

import pytest

from src.core.notifications.manager import helpers as nh

pytestmark = [pytest.mark.unit]

_WS_RUN_SRC = r"\s{2,}"


def test_sanitize_does_not_re_sub_whitespace_run_regex():
    """Before the fix this failed: re.sub(literal) was called per preview."""
    real_sub = nh.re.sub
    calls = []

    def counting_sub(pattern, *args, **kwargs):
        if isinstance(pattern, str) and pattern == _WS_RUN_SRC:
            calls.append(pattern)
        return real_sub(pattern, *args, **kwargs)

    with patch.object(nh.re, "sub", counting_sub):
        for _ in range(100):
            # Whitespace runs arise both from literal spaces and from control
            # chars that the first (already precompiled) sub replaces with a
            # space.
            nh.sanitize_notification_content("hello   world\x00\x00again")
            nh.sanitize_notification_content("plain text")

    assert calls == [], (
        f"whitespace-run regex re-subbed {len(calls)} times in "
        "sanitize_notification_content; it must be a module-level precompiled constant"
    )


def test_sanitize_behavior_preserved_with_precompiled_pattern():
    assert nh.sanitize_notification_content("hello   world") == "hello world"
    assert nh.sanitize_notification_content("a\x00\x00b") == "a b"
    assert nh.sanitize_notification_content("  spaced   out  ") == "spaced out"
    assert nh.sanitize_notification_content("hello world") == "hello world"
    assert nh.sanitize_notification_content("") == ""
    assert nh.sanitize_notification_content(None) == ""

    # The precompiled constant exists with the exact pattern text (fails before).
    assert isinstance(nh._WHITESPACE_RUN_RE, re.Pattern)
    assert nh._WHITESPACE_RUN_RE.pattern == _WS_RUN_SRC
