"""Pin the sentinel guard that skips impossible normalization regex scans.

``QueryParser.parse`` normalizes the query with two regex passes: the phrase
regex (which collects and strips ``"exact phrases"``) and then the filter
regex (which collects and strips ``from:...`` style filters). A phrase match
can only exist when the query contains a quote and a filter match can only
exist when it contains a colon, so for an ordinary text query - the common
case on every search request - both full scans are pure overhead.

The guard in ``parse`` runs a scan only when its sentinel character is
present. These tests count ``sub`` calls to pin that skip, and pin that a
sentinel which disappears with an earlier pass (a colon inside a quoted
phrase) does not trigger the later scan.
"""

import pytest

from src.core.search.query.parser import QueryParser

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _CountingPattern:
    """Regex wrapper counting ``sub`` calls (the only pass ``parse`` uses)."""

    def __init__(self, real):
        self._real = real
        self.sub_calls = 0

    def sub(self, *args, **kwargs):
        self.sub_calls += 1
        return self._real.sub(*args, **kwargs)


def _counting_parser():
    parser = QueryParser()
    phrase = _CountingPattern(parser._phrase_regex)
    filt = _CountingPattern(parser._filter_regex)
    parser._phrase_regex = phrase
    parser._filter_regex = filt
    return parser, phrase, filt


def test_plain_text_query_skips_both_regex_scans():
    """No quote and no colon: neither regex may be applied."""
    parser, phrase, filt = _counting_parser()

    parsed = parser.parse("hello world plain text")

    assert phrase.sub_calls == 0
    assert filt.sub_calls == 0
    assert parsed.search_terms == ["hello", "world", "plain", "text"]
    assert parsed.filters == []
    assert parsed.exact_phrases == []


def test_each_sentinel_enables_only_its_own_scan():
    """A quote triggers the phrase pass; a colon triggers the filter pass."""
    parser, phrase, filt = _counting_parser()
    parser.parse('"exact phrase" tail')
    assert phrase.sub_calls == 1
    assert filt.sub_calls == 0

    parser, phrase, filt = _counting_parser()
    parser.parse("from:alice tail")
    assert phrase.sub_calls == 0
    assert filt.sub_calls == 1


def test_colon_inside_removed_phrase_does_not_trigger_filter_scan():
    """The filter guard checks the text left after phrase removal."""
    parser, phrase, filt = _counting_parser()

    parsed = parser.parse('"from:alice" hello')

    assert phrase.sub_calls == 1
    assert filt.sub_calls == 0
    assert parsed.filters == []
    assert parsed.search_terms == ["hello"]
    assert parsed.exact_phrases == ["from:alice"]


def test_guard_preserves_filter_and_phrase_results():
    """Sentinel-bearing queries still parse exactly as before the guard."""
    parser = QueryParser()

    parsed = parser.parse(
        'from:alice -has:link "exact phrase" hello after:2024-01-15 pinned:true'
    )

    assert parsed.search_terms == ["hello"]
    assert parsed.exact_phrases == ["exact phrase"]
    assert [f.filter_type.value for f in parsed.filters] == [
        "from",
        "has",
        "after",
        "pinned",
    ]
    assert [f.negated for f in parsed.filters] == [False, True, False, False]
