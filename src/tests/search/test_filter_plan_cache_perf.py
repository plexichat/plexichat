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
from src.core.search.manager.message_search import MessageSearchMixin
from src.core.search.query.filters import FilterProcessor
from src.core.search.query.ranking import RankingEngine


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
        # The needles are bound as two unpacked default-arg locals, not
        # indexed out of a tuple on every row.
        predicate = proc._build_filter_function(parsed.filters[0], user_id=7)
        assert predicate.__defaults__ == ("<@42>", "<@!42>")

    def test_has_link_predicate_inlines_needles_not_per_row(self):
        # The has:link predicate was the last structured-filter path still
        # re-entering a helper (``self._has_link``) on every row. It now
        # inlines both link needles and binds each row's content once;
        # ``_has_link`` remains for direct callers.
        class CountingLink(FilterProcessor):
            def __init__(self):
                super().__init__()
                self.link_calls = 0

            def _has_link(self, content):
                self.link_calls += 1
                return super()._has_link(content)

        proc = CountingLink()
        parsed = _parsed([QueryFilter(FilterType.HAS_ATTACHMENT, "link")])
        rows = [
            MessageSearchResult(id=1, message_id=1, content="see http://x.test"),
            MessageSearchResult(id=2, message_id=2, content="see https://x.test"),
            MessageSearchResult(id=3, message_id=3, content="no link here"),
            MessageSearchResult(id=4, message_id=4, content=None),
            MessageSearchResult(id=5, message_id=5, content=""),
        ]
        kept = proc.apply_filters(rows, parsed, user_id=7)
        assert [r.id for r in kept] == [1, 2]
        assert proc.link_calls == 0

    def test_exact_phrase_pass_keeps_all_phrases_and_folds_every_row(self):
        # The exact-phrase pass spells its first-missing-phrase
        # short-circuit as an explicit loop instead of building a
        # generator per row. The kept set/order (every phrase must be
        # present, case-insensitively) and the ``content_lowers`` side
        # table (a fold for every examined row, kept or dropped, for
        # the ranking stage to reuse) are unchanged.
        proc = CountingProcessor()
        rows = [
            MessageSearchResult(id=1, message_id=1, content="Hello World, QUICK brown"),
            MessageSearchResult(id=2, message_id=2, content="hello world only"),
            MessageSearchResult(id=3, message_id=3, content="quick brown only"),
            MessageSearchResult(id=4, message_id=4, content="unrelated body"),
        ]
        parsed = ParsedQuery(
            raw_query='"hello world" "quick brown"',
            exact_phrases=["Hello World", "QUICK brown"],
        )
        content_lowers: dict = {}
        kept = proc.apply_filters(
            rows, parsed, user_id=7, content_lowers=content_lowers
        )
        assert [r.id for r in kept] == [1]
        assert content_lowers == {id(r): r.content.lower() for r in rows}

        single = ParsedQuery(raw_query='"hello world"', exact_phrases=["hello world"])
        kept_single = proc.apply_filters(list(rows), single, user_id=7)
        assert [r.id for r in kept_single] == [1, 2]


class _MentionsParser:
    def parse(self, query):
        return ParsedQuery(raw_query=query)


class _PassThroughFilters:
    def apply_filters(self, results, parsed, user_id, **_kwargs):
        return results


class _MentionsIndexer:
    def __init__(self, hits):
        self.hits = hits

    def search_messages(self, **_kwargs):
        return list(self.hits)

    def search_messages_page(self, **_kwargs):
        return list(self.hits), None


class _MentionsManager(MessageSearchMixin):
    """Manager stub whose indexer returns one fixed page of hits."""

    def __init__(self, indexer):
        self._indexer = indexer
        self._config = {"result_limit": 100, "result_cache_ttl_seconds": 0}
        self._query_parser = _MentionsParser()
        self._filter_processor = _PassThroughFilters()
        self._ranking_engine = RankingEngine()
        self._check_rate_limit = lambda user_id: None
        self._get_accessible_conversations = lambda *a, **k: [1]
        self._verify_results_visible = lambda uid, rows, cache=None: rows
        self._get_timestamp = lambda: 0

    def _enrich_message_results(self, results, user_id):
        return results


def _mention_hits():
    # Scores descend in list order so ranking preserves backend order.
    contents = [
        (1, "hi <@42>"),
        (2, "hi <@!42>"),
        (3, "hi <@43>"),
        (4, None),
        (5, "plain text"),
    ]
    return [
        MessageSearchResult(id=i, message_id=i, content=c, score=float(60 - 10 * i))
        for i, c in contents
    ]


def test_manager_mentions_user_keeps_both_forms_on_both_paths():
    # The manager ``mentions_user`` comprehensions (offset and paged) format
    # their needles once and bind each row's content once; the kept set must
    # still be exactly the two mention forms, with None content dropped.
    for path in ("offset", "paged"):
        mgr = _MentionsManager(_MentionsIndexer(_mention_hits()))
        if path == "offset":
            kept = [
                r.id
                for r in mgr.search_messages(
                    user_id=7, query="hi", mentions_user=42, limit=10
                )
            ]
        else:
            kept = [
                r.id
                for r in mgr.search_messages_page(
                    user_id=7, query="hi", mentions_user=42, limit=10
                ).results
            ]
        assert kept == [1, 2], path
