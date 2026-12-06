"""PERF: channel-id bookmarks use the bulk binding + verdict batch.

Server-channel bookmarks store the client-facing channel id in
``user_bookmarks.conversation_id`` (the UI only holds that id). The bulk
``srv_channels`` binding read used to skip ids that were themselves channel
ids, so every such row fell back to ``_conversation_read_allowed``: a
``channel_exists`` SELECT, a ``get_channel`` read and a ``has_permission``
walk per bookmark. Those ids are now bound to their channel row -- the same
precedence the per-row path uses -- so the page pays one bounded ``IN`` read
plus one viewer-scoped ``get_permissions_batch`` call per server.

Run with: pytest src/tests/messaging/test_bookmark_list_channel_id_binding_batch.py -q -n 0
"""

import sys
from types import ModuleType, SimpleNamespace

import pytest

from src.core.messaging.services.bookmarks import BookmarkService

pytestmark = pytest.mark.unit

USER = 995001
SERVER = 99
CHANNEL_A, CHANNEL_B, CHANNEL_TOMBSTONE = 995200, 995201, 995202
CONV_A, CONV_B, CONV_TOMBSTONE = 995300, 995301, 995302
MSG_A, MSG_B, MSG_TOMBSTONE = 995400, 995401, 995402


@pytest.fixture(autouse=True)
def _fake_api(monkeypatch):
    """Scope the servers module per test without importing the real src.api."""
    fake = ModuleType("src.api")
    holder = {"servers": None}
    fake.get_servers = lambda: holder["servers"]
    monkeypatch.setitem(sys.modules, "src.api", fake)
    monkeypatch.setattr(sys.modules["src"], "api", fake, raising=False)
    return holder


class _DB:
    def __init__(self, page_rows, channel_rows, bulk_fails=False):
        self.page_rows = page_rows
        self.channel_rows = channel_rows
        self.bulk_fails = bulk_fails
        self.bulk_queries = []

    def fetch_all(self, query, params=None):
        if "FROM user_bookmarks" in query:
            return [dict(r) for r in self.page_rows]
        if "FROM srv_channels" in query:
            self.bulk_queries.append(tuple(params or ()))
            if self.bulk_fails:
                raise RuntimeError("channel store down")
            wanted = set(params or ())
            return [
                dict(r)
                for r in self.channel_rows
                if int(r["id"]) in wanted or int(r["conversation_id"] or 0) in wanted
            ]
        return []

    def fetch_one(self, query, params=None):
        return None


class _Servers:
    def __init__(self, db, denied_channels=()):
        self._db = db
        self._setup_complete = True
        self.denied_channels = set(denied_channels)
        self.existence_calls = []
        self.reverse_calls = []
        self.get_channel_calls = []
        self.permission_calls = []
        self.batch_calls = []
        self.role_handler = SimpleNamespace(get_permissions_batch=self._batch)

    def _get_manager(self):
        return self

    def _batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        return {
            int(cid): {"messages.read": int(cid) not in self.denied_channels}
            for cid in channel_ids
        }

    def channel_exists(self, channel_id):
        # The real probe ignores ``deleted``; get_channel applies that filter.
        self.existence_calls.append(channel_id)
        return True

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(conversation_id)
        return None

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((channel_id, user_id))
        if channel_id == CHANNEL_TOMBSTONE:
            return None  # deleted channel: get_channel filters it out
        return SimpleNamespace(server_id=SERVER)

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.permission_calls.append((user_id, server_id, permission, channel_id))
        return channel_id not in self.denied_channels


class _Messaging:
    def __init__(self, messages):
        self.messages = messages
        self._participant_svc = SimpleNamespace(is_participant=lambda conv, uid: True)

    def get_messages_by_ids(self, user_id, ids):
        return {int(m): self.messages[int(m)] for m in ids if int(m) in self.messages}

    def get_message(self, user_id, mid):
        return self.messages.get(int(mid))


def _page_rows():
    specs = [
        (MSG_A, CHANNEL_A),
        (MSG_B, CHANNEL_B),
        (MSG_TOMBSTONE, CHANNEL_TOMBSTONE),
    ]
    return [
        {
            "id": 2000 + i,
            "user_id": USER,
            "message_id": mid,
            "conversation_id": conv,
            "label": None,
            "created_at": 1700000000000 + i,
        }
        for i, (mid, conv) in enumerate(specs)
    ]


def _messages():
    return {
        MSG_A: SimpleNamespace(
            id=MSG_A, content="a", author_id=1, created_at=1, conversation_id=CONV_A
        ),
        MSG_B: SimpleNamespace(
            id=MSG_B, content="b", author_id=1, created_at=1, conversation_id=CONV_B
        ),
        MSG_TOMBSTONE: SimpleNamespace(
            id=MSG_TOMBSTONE,
            content="t",
            author_id=1,
            created_at=1,
            conversation_id=CONV_TOMBSTONE,
        ),
    }


def _channel_rows():
    return [
        {"id": CHANNEL_A, "server_id": SERVER, "conversation_id": CONV_A, "deleted": 0},
        {"id": CHANNEL_B, "server_id": SERVER, "conversation_id": CONV_B, "deleted": 0},
        {
            "id": CHANNEL_TOMBSTONE,
            "server_id": SERVER,
            "conversation_id": CONV_TOMBSTONE,
            "deleted": 1,
        },
    ]


def _run(holder, db, servers, user_id=USER):
    holder["servers"] = servers
    return BookmarkService(db, _Messaging(_messages())).get_bookmarks(user_id)


def test_channel_id_form_is_batched_not_resolved_per_row(_fake_api):
    db = _DB(_page_rows(), _channel_rows())
    servers = _Servers(db)

    got = _run(_fake_api, db, servers)

    # The tombstone cannot be proven in bulk; the per-row resolver denies it.
    assert [r["message_id"] for r in got] == [MSG_A, MSG_B]
    assert len(db.bulk_queries) == 1
    # Channel-id rows no longer pay channel_exists/get_channel per bookmark.
    assert servers.existence_calls == [CHANNEL_TOMBSTONE]
    assert servers.get_channel_calls == [(CHANNEL_TOMBSTONE, USER)]
    assert servers.reverse_calls == []
    assert servers.batch_calls == [(USER, SERVER, (CHANNEL_A, CHANNEL_B))]
    assert servers.permission_calls == []


def test_batch_verdict_stays_viewer_specific(_fake_api):
    db = _DB(_page_rows(), _channel_rows())
    servers = _Servers(db, denied_channels={CHANNEL_B})

    got = _run(_fake_api, db, servers)

    assert [r["message_id"] for r in got] == [MSG_A]
    assert servers.batch_calls == [(USER, SERVER, (CHANNEL_A, CHANNEL_B))]


def test_failed_bulk_read_keeps_fail_closed_per_row_fallback(_fake_api):
    db = _DB(_page_rows(), _channel_rows(), bulk_fails=True)
    servers = _Servers(db)

    got = _run(_fake_api, db, servers)

    # The per-row path still runs, drops the tombstone and keeps viewable rows.
    assert [r["message_id"] for r in got] == [MSG_A, MSG_B]
    assert servers.batch_calls == []
    assert set(servers.existence_calls) == {
        CHANNEL_A,
        CHANNEL_B,
        CHANNEL_TOMBSTONE,
    }
