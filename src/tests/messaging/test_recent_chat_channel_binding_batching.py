"""PERF: recent-chat channel-gate binding must be one chunked bulk query.

``LastChatService.get_recent_chats`` used to resolve the backing server
channel with one ``channel_exists`` probe plus one
``get_channel_by_conversation`` probe per row, before the (already batched)
``messages.read`` verdict. Both probes are membership-agnostic SQL reads over
``srv_channels``. This pins the query count to one bounded IN query per chunk
and checks that row order, unread counts and the viewer-specific read verdict
are unchanged.
"""

import sys
from types import ModuleType, SimpleNamespace

import pytest

from src.core.messaging.services import last_chat as module_under_test
from src.core.messaging.services.last_chat import LastChatService

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

USER = 42
SERVER = 7
BASE_CONVERSATION = 9000
BASE_CHANNEL = 6000


class _DB:
    def __init__(self, conversation_ids, channel_rows):
        self.rows = [
            {
                "conversation_id": cid,
                "accessed_at": 1700000000000 + i,
                "unread_count": i,
                "last_message_at": 1700000000001,
                "last_message_id": 5000 + i,
            }
            for i, cid in enumerate(conversation_ids)
        ]
        self.channel_rows = [dict(r) for r in channel_rows]
        self.binding_queries = []

    def fetch_all(self, query, params=None):
        if "FROM user_recent_chats" in query:
            return [dict(r) for r in self.rows]
        if "FROM srv_channels" in query:
            self.binding_queries.append(tuple(params or ()))
            wanted = {int(p) for p in (params or ())}
            return [
                dict(r)
                for r in self.channel_rows
                if int(r["id"]) in wanted
                or (
                    r.get("conversation_id") is not None
                    and int(r["conversation_id"]) in wanted
                )
            ]
        return []

    def fetch_one(self, query, params=None):
        return None


class _Manager:
    def __init__(self, db):
        self._db = db


class _Servers:
    def __init__(self, db, *, deny=(), no_manager=False):
        self.store_db = db
        if not no_manager:
            self._db = db
        self._setup_complete = True
        self.deny = set(deny)
        self.no_manager = no_manager
        self.channel_exists_calls = []
        self.reverse_calls = []
        self.batch_calls = []

    def _get_manager(self):
        if self.no_manager:
            raise RuntimeError("alternate backend has no manager")
        return _Manager(self._db)

    def channel_exists(self, conversation_id):
        self.channel_exists_calls.append(conversation_id)
        return any(
            int(r["id"]) == int(conversation_id) for r in self.store_db.channel_rows
        )

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(conversation_id)
        for row in self.store_db.channel_rows:
            if row.get("deleted"):
                continue
            if row.get("conversation_id") is not None and int(
                row["conversation_id"]
            ) == int(conversation_id):
                return {"id": row["id"], "server_id": row["server_id"]}
        return None

    def get_channel(self, channel_id, user_id):
        return SimpleNamespace(server_id=SERVER)

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        try:
            cid = int(channel_id)
        except (TypeError, ValueError):
            return False
        return permission != "messages.read" or cid not in self.deny

    @property
    def role_handler(self):
        return SimpleNamespace(get_permissions_batch=self._get_permissions_batch)

    def _get_permissions_batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        return {
            int(cid): {"messages.read": int(cid) not in self.deny}
            for cid in channel_ids
        }


@pytest.fixture(autouse=True)
def _fake_api(monkeypatch):
    fake = ModuleType("src.api")
    holder = {"servers": None}
    fake.get_servers = lambda: holder["servers"]
    # ``import src.api as api`` binds the parent package attribute first, so
    # replacing ``sys.modules`` alone is not enough once any other test module
    # in the process has imported the real API; the stub must own both.
    monkeypatch.setitem(sys.modules, "src.api", fake)
    monkeypatch.setattr(sys.modules["src"], "api", fake, raising=False)
    return holder


def _channels(n):
    return [
        {
            "id": BASE_CHANNEL + i,
            "server_id": SERVER,
            "conversation_id": BASE_CONVERSATION + i,
            "deleted": 0,
        }
        for i in range(n)
    ]


def _run(holder, servers, conversation_ids):
    holder["servers"] = servers
    svc = LastChatService(_DB(conversation_ids, _channels(len(conversation_ids))), _P())
    return svc.get_recent_chats(USER, limit=len(conversation_ids))


class _P:
    def is_participant(self, conversation_id, user_id):
        return True


def test_binding_query_count_is_flat_as_page_grows(_fake_api):
    counts = {}
    for n in (2, 6, 10):
        conv_ids = [BASE_CONVERSATION + i for i in range(n)]
        db = _DB(conv_ids, _channels(n))
        servers = _Servers(db)
        _fake_api["servers"] = servers
        result = LastChatService(db, _P()).get_recent_chats(USER, limit=n)

        assert [row["conversation_id"] for row in result] == conv_ids
        assert [row["unread_count"] for row in result] == list(range(n))
        # One bulk IN query, regardless of page size; zero per-row probes.
        assert len(db.binding_queries) == 1, db.binding_queries
        assert servers.channel_exists_calls == [], servers.channel_exists_calls
        assert servers.reverse_calls == [], servers.reverse_calls
        counts[n] = len(db.binding_queries)
    assert counts == {2: 1, 6: 1, 10: 1}, counts


def test_bulk_values_preserve_order_and_viewer_verdict(_fake_api):
    conv_ids = [BASE_CONVERSATION + i for i in range(4)]
    denied = BASE_CHANNEL + 2
    db = _DB(conv_ids, _channels(4))
    servers = _Servers(db, deny={denied})
    _fake_api["servers"] = servers
    result = LastChatService(db, _P()).get_recent_chats(USER, limit=4)

    # The denied backing channel is dropped; every other row keeps its order
    # and viewer-specific unread count. No per-row has_permission fan-out.
    assert [row["conversation_id"] for row in result] == [
        BASE_CONVERSATION,
        BASE_CONVERSATION + 1,
        BASE_CONVERSATION + 3,
    ]
    assert [row["unread_count"] for row in result] == [0, 1, 3]
    assert len(db.binding_queries) == 1
    assert set(servers.batch_calls[0][2]) == {
        BASE_CHANNEL,
        BASE_CHANNEL + 1,
        BASE_CHANNEL + 2,
        BASE_CHANNEL + 3,
    }


def test_dm_rows_still_resolve_to_no_gate(_fake_api):
    conv_ids = [BASE_CONVERSATION, BASE_CONVERSATION + 1, BASE_CONVERSATION + 99]
    db = _DB(conv_ids, _channels(2))
    servers = _Servers(db)
    _fake_api["servers"] = servers
    result = LastChatService(db, _P()).get_recent_chats(USER, limit=3)
    # A conversation with no backing channel row is a DM: gate is None, so
    # the row survives with its viewer state intact and in page order.
    assert [row["conversation_id"] for row in result] == conv_ids
    assert len(db.binding_queries) == 1


def test_chunking_keeps_each_in_list_bounded(_fake_api):
    n = 7
    conv_ids = [BASE_CONVERSATION + i for i in range(n)]
    db = _DB(conv_ids, _channels(n))
    servers = _Servers(db)
    _fake_api["servers"] = servers
    original = module_under_test._RECENT_CHAT_CHANNEL_BATCH_CHUNK
    module_under_test._RECENT_CHAT_CHANNEL_BATCH_CHUNK = 3
    try:
        result = LastChatService(db, _P()).get_recent_chats(USER, limit=n)
    finally:
        module_under_test._RECENT_CHAT_CHANNEL_BATCH_CHUNK = original
    assert len(result) == n
    assert [len(params) for params in db.binding_queries] == [6, 6, 2]


def test_alternate_backend_keeps_exact_per_row_gate(_fake_api):
    conv_ids = [BASE_CONVERSATION, BASE_CONVERSATION + 1]
    db = _DB(conv_ids, _channels(2))
    servers = _Servers(db, no_manager=True, deny={BASE_CHANNEL + 1})
    _fake_api["servers"] = servers
    result = LastChatService(db, _P()).get_recent_chats(USER, limit=2)

    assert [row["conversation_id"] for row in result] == [BASE_CONVERSATION]
    assert db.binding_queries == []
    assert len(servers.channel_exists_calls) == 2
