"""The per-message spoiler check uses a module-level precompiled regex.

``ContentFilterService.validate_content`` runs on every message. Its spoiler
check used to call ``re.search`` with a literal pattern string on each call,
paying ``re``'s internal cache lookup every time. The pattern is now compiled
once at import. These tests pin that behaviour deterministically (call counts
and structure rather than flaky wall-clock numbers), so a regression back to
the per-call form fails loudly.
"""

from unittest.mock import patch

import pytest

from src.core.messaging.services import content_filter as cf
from src.core.messaging.services.content_filter import ContentFilterService

pytestmark = [pytest.mark.unit]


def _service() -> ContentFilterService:
    svc = object.__new__(ContentFilterService)
    svc._profanity_words = set()
    svc._nsfw_patterns = [cf.re.compile(p, cf.re.IGNORECASE) for p in cf.NSFW_PATTERNS]
    return svc


def test_validate_content_never_calls_re_search_on_hot_path():
    """Before the fix this failed: re.search(literal) was called per message."""
    svc = _service()
    real_search = cf.re.search
    calls = []

    def counting(*args, **kwargs):
        calls.append(args[0] if args else None)
        return real_search(*args, **kwargs)

    with patch.object(cf.re, "search", counting):
        result = svc.validate_content("a clean message without any spoilers")

    assert result.valid is True
    assert result.has_spoilers is False
    assert calls == [], "validate_content must not call re.search on the hot path"


def test_spoiler_detection_still_correct_with_precompiled_pattern():
    """Behaviour preserved, and the compiled constant exists (fails before)."""
    svc = _service()
    assert svc.validate_content("before ||hidden text|| after").has_spoilers is True
    assert svc.validate_content("no spoiler here").has_spoilers is False
    assert isinstance(cf._SPOILER_PATTERN, cf.re.Pattern)
    assert cf._SPOILER_PATTERN.pattern == r"\|\|.+?\|\|"
