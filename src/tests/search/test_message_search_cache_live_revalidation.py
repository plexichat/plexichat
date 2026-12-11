"""Message-search result memos must be re-checked against the live ACL.

The short-TTL result cache is keyed by the subject and the resolved readable
conversation set. That set does not capture every authorization input: a
channel override, a role change or a membership removal whose participant-row
cleanup lagged can withdraw ``messages.read`` while the set stays identical.
Serving the warm entry would then return message bodies the caller may no
longer read. The documented contract is that permissions are checked live
before a cached answer is served, so a cache hit still runs the per-result
visibility gate and drops revoked rows.

The tests are non-vacuous: without the re-check the second search returns the
private body from the warm entry (the indexer call count proves the hit).

Run with::

    pytest src/tests/search/test_message_search_cache_live_revalidation.py -q -n 0
"""

from __future__ import annotations

import pytest

from src.core.search.manager.access import AccessControlMixin
from src.core.search.manager.message_search import MessageSearchMixin
from src.core.search.models import MessageSearchResult
from src.core.search.query import QueryParser, RankingEngine

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.search]

USER = 1
CONV = 7
SECRET = "PRIVATE-BODY-OF-CONV-7"


class _PassFilters:
    def apply_filters(self, results, parsed, user_id, **_kwargs):
        return results


class _EchoIndexer:
    """Echo every readable conversation as an unmistakable private body."""

    def __init__(self):
        self.calls = 0

    def _hits(self, conversation_ids):
        return [
            MessageSearchResult(
                id=cid,
                message_id=cid,
                content=f"PRIVATE-BODY-OF-CONV-{cid}",
                conversation_id=cid,
            )
            for cid in conversation_ids or ()
        ]

    def search_messages(self, *, query, conversation_ids=None, **kwargs):
        self.calls += 1
        return self._hits(conversation_ids)

    def search_messages_page(self, *, query, conversation_ids=None, **kwargs):
        self.calls += 1
        return self._hits(conversation_ids), None


class _CacheHost(MessageSearchMixin):
    """Readable set never changes; only the per-channel ACL verdict flips."""

    def __init__(self, allowed):
        self._config = {"result_limit": 100}
        self._indexer = _EchoIndexer()
        self._query_parser = QueryParser()
        self._filter_processor = _PassFilters()
        self._ranking_engine = RankingEngine()
        self._allowed = set(allowed)
        self._readable = (CONV,)
        self._search_rate_window_started_ms = {}
        self._search_rate_count = {}

    def _check_rate_limit(self, user_id):
        pass

    def _get_accessible_conversations(
        self, user_id, conversation_id=None, server_id=None, channel_id=None
    ):
        # Mimics a scope derived from a surviving msg_participants row: a
        # messages.read revocation does not change it.
        return list(self._readable)

    def _verify_results_visible(self, user_id, results, access_cache=None):
        return [r for r in results if r.conversation_id in self._allowed]

    def _enrich_message_results(self, results, user_id):
        return results

    def _get_timestamp(self):
        return 1


def _contents(page):
    results = page.results if hasattr(page, "results") else page
    return [r.content for r in results]


def test_offset_search_revalidates_warm_entry_after_revocation():
    host = _CacheHost({CONV})
    assert _contents(host.search_messages(USER, "secret", limit=10)) == [SECRET]
    assert host._indexer.calls == 1

    host._allowed = set()  # messages.read revoked; readable set unchanged

    assert _contents(host.search_messages(USER, "secret", limit=10)) == []
    # The second call was served by the warm memo (no backend work) and the
    # stale entry was evicted rather than re-served...
    assert host._indexer.calls == 1
    # ...so the next identical request recomputes from the backend.
    assert _contents(host.search_messages(USER, "secret", limit=10)) == []
    assert host._indexer.calls == 2


def test_paged_search_revalidates_warm_entry_after_revocation():
    host = _CacheHost({CONV})
    first = host.search_messages_page(user_id=USER, query="secret", limit=10)
    assert _contents(first) == [SECRET]
    assert host._indexer.calls == 1

    host._allowed = set()

    second = host.search_messages_page(user_id=USER, query="secret", limit=10)
    assert _contents(second) == []
    assert host._indexer.calls == 1

    third = host.search_messages_page(user_id=USER, query="secret", limit=10)
    assert _contents(third) == []
    assert host._indexer.calls == 2


def test_unchanged_acl_still_serves_the_warm_entry():
    """Control: re-checking must not disable the memo for a valid viewer."""
    host = _CacheHost({CONV})

    first = host.search_messages_page(user_id=USER, query="secret", limit=10)
    second = host.search_messages_page(user_id=USER, query="secret", limit=10)

    assert _contents(first) == _contents(second) == [SECRET]
    assert host._indexer.calls == 1


# --- conversation-id filter enforces the backing channel grant ---------------

BACKING_CHANNEL = 20
CHANNEL_CONV = 200
DM_CONV = 300


class _ScopeDB:
    def fetch_one(self, sql, params=()):
        s = " ".join(sql.split())
        if "FROM msg_participants" in s:
            return {"conversation_id": params[0]}
        return None

    def fetch_all(self, sql, params=()):
        s = " ".join(sql.split())
        if "FROM msg_conversations" in s and "deleted = 1" in s:
            return []
        if "FROM srv_channels" in s and "conversation_id IN" in s:
            return [
                {
                    "id": BACKING_CHANNEL,
                    "server_id": 1,
                    "conversation_id": CHANNEL_CONV,
                    "deleted": 0,
                }
            ]
        if "FROM srv_channels" in s and "id IN" in s:
            return [{"id": BACKING_CHANNEL, "server_id": 1}]
        return []


class _Servers:
    def __init__(self, readable):
        self.readable = readable

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return (
            self.readable
            and permission == "messages.read"
            and channel_id == BACKING_CHANNEL
        )


class _ScopeHost(AccessControlMixin):
    def __init__(self, readable):
        self._db = _ScopeDB()
        self._servers = _Servers(readable)


def test_conversation_filter_denies_channel_without_read_grant():
    assert (
        _ScopeHost(False)._get_accessible_conversations(
            USER, conversation_id=CHANNEL_CONV
        )
        == []
    )


def test_conversation_filter_allows_channel_with_read_grant():
    assert _ScopeHost(True)._get_accessible_conversations(
        USER, conversation_id=CHANNEL_CONV
    ) == [CHANNEL_CONV]


def test_conversation_filter_keeps_genuine_dm():
    assert _ScopeHost(False)._get_accessible_conversations(
        USER, conversation_id=DM_CONV
    ) == [DM_CONV]
