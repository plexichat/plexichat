"""SECURITY: a server-channel message must stay hidden in global search even
when its index row has no ``channel_id``.

``_verify_results_visible`` re-checks per-result visibility before returning a
page. A hit that carries a ``channel_id`` is gated on that channel's
``messages.read`` grant; a hit without one is gated only on ``msg_participants``
membership of its conversation. For server channels that participation check is
not a read grant -- every member of the server is a participant regardless of
per-channel overrides. An index document whose ``channel_id`` was never filled
(legacy rows, a failed reverse lookup at write time) therefore lets a caller
denied ``messages.read`` read private-channel content simply by naming the
conversation id in ``/search/messages`` (or via an unfiltered search).

The fix must resolve the authoritative backing channel from the conversation id
and require the channel read grant there, while still allowing genuine DMs that
have no backing channel. Run with::

    pytest src/tests/search/test_message_search_missing_channel_id_leak.py -q -n 0
"""

from __future__ import annotations

import pytest

from src.core.search.manager.access import AccessControlMixin
from src.core.search.manager.message_search import MessageSearchMixin
from src.core.search.models import MessageSearchResult
from src.core.search.query import FilterProcessor, QueryParser, RankingEngine

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.search]

CALLER = 100
SERVER = 1
PRIVATE_CHAN = 20
PRIVATE_CONV = 200
PUBLIC_CHAN = 10
PUBLIC_CONV = 100
DM_CONV = 300
SECRET = "MISSING_CHANNEL_ID_SECRET"


class _LeakingIndexer:
    """Always reports the private message, whatever filters it is given."""

    def __init__(self, conversation_id: int):
        self.conversation_id = conversation_id

    def _hit(self):
        return MessageSearchResult(
            id=1,
            message_id=1,
            content=SECRET,
            author_id=999,
            conversation_id=self.conversation_id,
            # The index row never got its channel linkage filled in.
            channel_id=None,
            server_id=SERVER if self.conversation_id != DM_CONV else None,
            created_at=1,
        )

    def search_messages_page(
        self,
        query,
        conversation_ids=None,
        server_ids=None,
        channel_ids=None,
        author_ids=None,
        limit=25,
        cursor=None,
    ):
        return [self._hit()], None

    def search_messages(
        self,
        query,
        conversation_ids=None,
        server_ids=None,
        channel_ids=None,
        author_ids=None,
        limit=25,
        offset=0,
    ):
        return [self._hit()]


class _DB:
    """Minimal DB double: participation + channel/conversation mappings."""

    def fetch_one(self, sql, params=None):
        s = " ".join(sql.split())
        if "FROM msg_participants" in s:
            conv_id, uid = (params or [None, None])[:2]
            if uid == CALLER and conv_id in (PRIVATE_CONV, PUBLIC_CONV, DM_CONV):
                return {"conversation_id": conv_id}
        return None

    def fetch_all(self, sql, params=None):
        s = " ".join(sql.split())
        if "FROM msg_conversations" in s and "deleted = 1" in s:
            return []
        if "FROM msg_participants" in s and "WHERE user_id" in s:
            return [
                {"conversation_id": PRIVATE_CONV},
                {"conversation_id": PUBLIC_CONV},
                {"conversation_id": DM_CONV},
            ]
        if "FROM srv_channels" in s and "conversation_id IN" in s:
            return [
                {
                    "id": PRIVATE_CHAN,
                    "server_id": SERVER,
                    "conversation_id": PRIVATE_CONV,
                    "deleted": 0,
                },
                {
                    "id": PUBLIC_CHAN,
                    "server_id": SERVER,
                    "conversation_id": PUBLIC_CONV,
                    "deleted": 0,
                },
            ]
        if "FROM srv_channels" in s and "JOIN srv_members" in s:
            return [
                {"channel_id": PRIVATE_CHAN, "conversation_id": PRIVATE_CONV},
                {"channel_id": PUBLIC_CHAN, "conversation_id": PUBLIC_CONV},
            ]
        if "FROM srv_channels WHERE id IN" in s:
            return [
                {"id": PRIVATE_CHAN, "server_id": SERVER},
                {"id": PUBLIC_CHAN, "server_id": SERVER},
            ]
        return []


class _Servers:
    def __init__(self, private_readable=False):
        self.private_readable = private_readable

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        if channel_id == PRIVATE_CHAN:
            return self.private_readable
        return permission == "messages.read" and channel_id == PUBLIC_CHAN


class _Host(MessageSearchMixin, AccessControlMixin):
    def __init__(self, conversation_id: int, *, private_readable=False):
        self._config = {
            "result_limit": 100,
            "result_cache_ttl_seconds": 0,
        }
        self._indexer = _LeakingIndexer(conversation_id)
        self._db = _DB()
        self._servers = _Servers(private_readable=private_readable)
        self._query_parser = QueryParser()
        self._filter_processor = FilterProcessor(self._db, None, self._servers)
        self._ranking_engine = RankingEngine()
        self._search_rate_window_started_ms = {}
        self._search_rate_count = {}

    def _check_rate_limit(self, user_id):
        pass

    def _get_timestamp(self):
        return 1

    def _enrich_message_results(self, results, user_id):
        return results


def _leaked(page):
    return any(SECRET in (r.content or "") for r in page.results)


def test_private_channel_message_without_indexed_channel_id_is_denied():
    """A read-denied member must not get the hit via the conversation alias."""
    host = _Host(PRIVATE_CONV)

    by_alias = host.search_messages_page(
        user_id=CALLER, query=SECRET, conversation_id=PRIVATE_CONV
    )
    assert not _leaked(by_alias), "private-channel content leaked via conversation_id"

    global_page = host.search_messages_page(user_id=CALLER, query=SECRET)
    assert not _leaked(global_page), "private-channel content leaked via global search"


def test_genuine_dm_without_backing_channel_still_returns_results():
    """Control: a DM has no channel grant to check and must remain searchable."""
    host = _Host(DM_CONV)

    page = host.search_messages_page(
        user_id=CALLER, query=SECRET, conversation_id=DM_CONV
    )

    assert _leaked(page), "the fix must not blanket-deny channel-less DM results"


def test_read_granted_member_can_find_the_same_message():
    """Control: with messages.read granted the private-channel hit is allowed."""
    host = _Host(PRIVATE_CONV, private_readable=True)

    page = host.search_messages_page(
        user_id=CALLER, query=SECRET, conversation_id=PRIVATE_CONV
    )

    assert _leaked(page), "a genuine reader must still see the message"
