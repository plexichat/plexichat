"""Regression guard: the embed XSS denylist must not backtrack super-linearly.

``DANGEROUS_PATTERNS`` scans user-controlled text: embed titles, field and
author names, field values, URL-preview metadata and profile bios. The
event-handler-in-a-tag rule used to be
``<\\s*[^>]*\\s*on\\w+\\s*=``. Both ``\\s*`` and ``[^>]*`` consume
whitespace, so a tag-shaped value with a long whitespace run ("<" followed
by N spaces) made the engine try every way of splitting that run before
failing: one 3 KB payload took over 200 seconds of CPU in a single
``re.search`` call.

The fix collapses the two redundant whitespace quantifiers into one
``[^>]*`` and bounds the trailing handler-name word run to 64 characters
(longer than any real DOM event handler). The accepted language is unchanged
for realistic input but the scan is now linear. These checks pin that shape
and the unchanged deny/allow behaviour without wall-clock timing, so they
are deterministic on a loaded CI worker.
"""

import pytest

from src.core.embeds.exceptions import EmbedSanitizationError
from src.core.embeds.validator.constants import DANGEROUS_PATTERNS
from src.core.embeds.validator.content import sanitize_content

pytestmark = [pytest.mark.security, pytest.mark.unit]


EVENT_HANDLER_RULE = next(
    p for p in DANGEROUS_PATTERNS if ">" in p.pattern and r"on\w" in p.pattern
)


def test_event_handler_rule_has_no_overlapping_quantifiers():
    """Two quantifiers over whitespace must never be reintroduced."""
    source = EVENT_HANDLER_RULE.pattern
    assert r"[^>]*\s*" not in source
    assert source.count("[^>]*") == 1
    # The word run is capped so it cannot rescan the tail from every
    # candidate start position ("<" + "on" * N used to be quadratic).
    assert r"\w{1,64}" in source


def test_adversarial_tag_shaped_payload_scans_without_matching():
    # This exact shape took >200 s with the old pattern. The structural
    # assertion above rejects a regression before this call, so a reverted
    # pattern fails fast instead of hanging here.
    payload = "<" + " " * 4000 + "X"
    assert EVENT_HANDLER_RULE.search(payload) is None
    assert sanitize_content(payload, "title") == payload


@pytest.mark.parametrize(
    "payload",
    [
        "<img src=x onerror=alert(1)>",
        "<div ONCLICK=foo()>",
        "<a\tonload = x>",
        "<onx=1>",
    ],
)
def test_event_handlers_in_tags_are_still_denied(payload):
    with pytest.raises(EmbedSanitizationError):
        sanitize_content(payload, "title")


@pytest.mark.parametrize(
    "text", ["done=complete", "onboarding=yes", "tone=", "phone=555-1234"]
)
def test_benign_on_word_patterns_are_still_accepted(text):
    assert sanitize_content(text, "title") == text
