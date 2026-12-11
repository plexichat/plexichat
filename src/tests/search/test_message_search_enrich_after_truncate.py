"""Focused regression: message search enriches only the rows it returns.

Both message-search paths over-fetch (``limit*2`` for the offset path and a
``max(limit*2, 50)`` backend page for the cursor path) so post-filters can drop
rows. Enrichment used to run on every fetched row before the final ``[:limit]``
slice, turning hidden surplus rows into bulk name lookups. Ranking is applied
first, the page is trimmed, and only the surviving rows are enriched. Result
order and ``next_cursor`` are unchanged.

Assertions here are deliberately scalar/attribute based (ids, counts, cursor)
so they pin both the work bound and result correctness without a full app boot.
"""

import pytest

from src.core.search.manager.message_search import MessageSearchMixin
from src.core.search.models import MessageSearchResult, ParsedQuery
from src.core.search.query.ranking import RankingEngine

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _Parser:
    def parse(self, query):
        return ParsedQuery(raw_query=query)

    def get_filter_suggestions(self, partial):
        return []


class _PassFilters:
    def apply_filters(self, results, parsed, user_id, **_kwargs):
        return results


class _Indexer:
    """Returns a single fixed backend page; records the requested limit."""

    def __init__(self, hits, next_cursor=None):
        self.hits = hits
        self.next_cursor = next_cursor
        self.page_limits = []

    def search_messages_page(self, **kwargs):
        self.page_limits.append(kwargs.get("limit"))
        return self.hits, self.next_cursor

    def search_messages(self, **kwargs):
        self.page_limits.append(kwargs.get("limit"))
        return self.hits


class _Manager(MessageSearchMixin):
    def __init__(self, indexer):
        self._indexer = indexer
        self._config = {"result_limit": 100, "result_cache_ttl_seconds": 0}
        self._query_parser = _Parser()
        self._filter_processor = _PassFilters()
        self._ranking_engine = RankingEngine()
        self._check_rate_limit = lambda user_id: None
        self._get_accessible_conversations = lambda *a, **k: [1]
        self._verify_results_visible = lambda uid, rows, cache=None: rows
        self._get_timestamp = lambda: 0
        self.enriched_ids = []

    def _enrich_message_results(self, results, user_id):
        self.enriched_ids = [r.id for r in results]
        return results


def _hits(n):
    # Backend order (rank DESC) == score order; id doubles as the score so the
    # expected top-N is deterministic and easy to assert.
    return [
        MessageSearchResult(id=i, message_id=i, content="needle", score=float(i))
        for i in range(n, 0, -1)
    ]


def test_paged_search_enriches_only_returned_rows():
    hits = _hits(50)
    indexer = _Indexer(hits, next_cursor=None)
    mgr = _Manager(indexer)

    page = mgr.search_messages_page(user_id=1, query="needle", limit=5)

    # Correctness: top five by score, in descending score order.
    assert [r.id for r in page.results] == [50, 49, 48, 47, 46]
    assert page.next_cursor is None
    assert indexer.page_limits == [50]  # max(limit*2, 50) backend page
    # Work bound: only the five returned rows are enriched, not all fifty.
    assert len(mgr.enriched_ids) == 5
    assert mgr.enriched_ids == [r.id for r in page.results]


def test_paged_search_enrichment_budget_grows_with_page_not_with_backend():
    # A larger backend page must not increase enrichment work once the page is
    # full: the budget is the requested limit, not the scanned row count.
    for backend_hits in (30, 80, 200):
        mgr = _Manager(_Indexer(_hits(backend_hits), next_cursor=None))
        page = mgr.search_messages_page(user_id=1, query="needle", limit=5)
        assert len(page.results) == 5
        assert len(mgr.enriched_ids) == 5
        assert mgr.enriched_ids == [r.id for r in page.results]


def test_offset_search_enriches_only_final_page():
    hits = _hits(10)  # == limit*2 over-fetch for limit=5
    indexer = _Indexer(hits)
    mgr = _Manager(indexer)

    final = mgr.search_messages(user_id=1, query="needle", limit=5)

    assert [r.id for r in final] == [10, 9, 8, 7, 6]
    assert indexer.page_limits == [10]
    assert len(mgr.enriched_ids) == 5
    assert mgr.enriched_ids == [r.id for r in final]
