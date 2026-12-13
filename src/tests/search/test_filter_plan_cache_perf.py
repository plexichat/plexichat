"""Call-count regression: structured-filter plans rebuild per backend page.

``search_messages_page`` runs ``FilterProcessor.apply_filters`` once per
backend page with the same parsed query. Building each predicate folded
its value again (``pinned:``/``has:``), re-folded the alias and
re-resolved the name (``from:``/``mentions:``/``in:``), and re-parsed
the date with ``strptime`` (``before:``/``after:``) — once per page per
filter. Threading one ``filter_plan_cache`` dict through the scan builds
each distinct (type, value, user_id) predicate once. Direct callers that
pass no cache keep the previous per-call building.
"""

import pytest

from src.core.search.models import (
    FilterType,
    MessageSearchResult,
    ParsedQuery,
    QueryFilter,
)
from src.core.search.query.filters import FilterProcessor


class CountingProcessor(FilterProcessor):
    def __init__(self):
        super().__init__()
        self.date_calls = 0
        self.resolve_user_calls = 0

    def _date_to_timestamp(self, date_str):
        self.date_calls += 1
        return super()._date_to_timestamp(date_str)

    def _resolve_user(self, identifier, caller_id=None):
        self.resolve_user_calls += 1
        return super()._resolve_user(identifier, caller_id)


def _page(page, n=20):
    return [
        MessageSearchResult(
            id=page * 1000 + i,
            message_id=page * 1000 + i,
            content="hello world https://example.com/x",
            author_id=42,
            conversation_id=1,
            created_at=1700000000000 + i * 1000,
            is_pinned=(i % 3 == 0),
        )
        for i in range(n)
    ]


_FILTERS = [
    QueryFilter(FilterType.BEFORE_DATE, "2024-01-01"),
    QueryFilter(FilterType.AFTER_DATE, "2020-01-01"),
    QueryFilter(FilterType.HAS_ATTACHMENT, "LINK"),
    QueryFilter(FilterType.PINNED, "TrUe"),
    QueryFilter(FilterType.FROM_USER, "42"),
]


def _parsed(filters):
    return ParsedQuery(raw_query="hello", search_terms=["hello"], filters=filters)


@pytest.mark.search
class TestFilterPlanCache:
    def test_paged_scan_builds_each_predicate_once(self):
        pages = 10
        # Baseline (no cache): rebuilt per page — the previous behaviour.
        plain = CountingProcessor()
        plain_kept = [
            r.id
            for p in range(pages)
            for r in plain.apply_filters(_page(p), _parsed(_FILTERS), user_id=7)
        ]
        assert plain.date_calls == 2 * pages
        assert plain.resolve_user_calls == pages

        # Threaded: one plan per distinct filter for the whole scan.
        threaded = CountingProcessor()
        cache: dict = {}
        threaded_kept = [
            r.id
            for p in range(pages)
            for r in threaded.apply_filters(
                _page(p), _parsed(_FILTERS), user_id=7, filter_plan_cache=cache
            )
        ]
        assert threaded.date_calls == 2, (
            f"_date_to_timestamp called {threaded.date_calls} times over "
            f"{pages} pages; expected 2 (once per date filter)"
        )
        assert threaded.resolve_user_calls == 1, (
            f"_resolve_user called {threaded.resolve_user_calls} times over "
            f"{pages} pages; expected 1"
        )
        assert threaded_kept == plain_kept

    def test_plans_keyed_by_user_so_from_me_never_shares(self):
        proc = CountingProcessor()
        cache: dict = {}
        parsed = _parsed([QueryFilter(FilterType.FROM_USER, "me")])
        results = [
            MessageSearchResult(id=1, message_id=1, content="hi", author_id=7),
            MessageSearchResult(id=2, message_id=2, content="hi", author_id=8),
        ]

        as_seven = proc.apply_filters(
            list(results), parsed, user_id=7, filter_plan_cache=cache
        )
        as_eight = proc.apply_filters(
            list(results), parsed, user_id=8, filter_plan_cache=cache
        )

        assert [r.id for r in as_seven] == [1]
        assert [r.id for r in as_eight] == [2]
        assert proc.resolve_user_calls == 2

    def test_unbuildable_filter_plan_cached_as_none(self):
        proc = CountingProcessor()
        cache: dict = {}
        parsed = _parsed([QueryFilter(FilterType.BEFORE_DATE, "not-a-date")])

        for p in range(3):
            kept = proc.apply_filters(
                _page(p), parsed, user_id=7, filter_plan_cache=cache
            )
            # An unparseable date filters nothing out, on every page.
            assert len(kept) == 20
        assert proc.date_calls == 1

    def test_mentions_predicate_prebuilds_needles_not_per_row(self):
        # The mentions: predicate used to re-enter ``_check_mentions`` per
        # row, formatting both ``<@id>`` needles on every invocation even
        # though the plan cache already reused the predicate across pages.
        # The needles are now built once at predicate-build time.
        class CountingMentions(FilterProcessor):
            def __init__(self):
                super().__init__()
                self.check_calls = 0

            def _check_mentions(self, result, user_id):
                self.check_calls += 1
                return super()._check_mentions(result, user_id)

        proc = CountingMentions()
        parsed = _parsed([QueryFilter(FilterType.MENTIONS_USER, "42")])
        rows = [
            MessageSearchResult(id=1, message_id=1, content="hi <@42>"),
            MessageSearchResult(id=2, message_id=2, content="hi <@!42>"),
            MessageSearchResult(id=3, message_id=3, content="hi <@43>"),
            MessageSearchResult(id=4, message_id=4, content=None),
        ]
        kept = proc.apply_filters(rows, parsed, user_id=7)
        assert [r.id for r in kept] == [1, 2]
        assert proc.check_calls == 0
