"""PERF: bookmark listing resolves srv_channels bindings with one bulk IN read.

``BookmarkService.get_bookmarks`` already batches message/pin/attachment reads
and deduplicates the viewer verdict per conversation.  The remaining hot path
is the conversation -> channel binding: ``_conversation_read_allowed`` used to
issue a ``channel_exists`` SELECT and a ``get_channel_by_conversation`` SELECT
per distinct conversation on the page.  Those are viewer-independent reads of
``srv_channels`` and are now folded into one bounded ``IN`` query per chunk.
The viewer-specific ``messages.read`` verdict is still computed per proven
channel, and anything the bulk read cannot prove keeps the original
fail-closed per-row resolver.

Run with: pytest src/tests/messaging/test_bookmark_list_channel_binding_batch.py -q -n 0
"""

import sys
from types import ModuleType, SimpleNamespace

import pytest

from src.core.messaging.services.bookmarks import BookmarkService

pytestmark = pytest.mark.unit

USER = 991001
OTHER_USER = 991002
SERVER = 77
CONV_A, CONV_B, CONV_DM = 991100, 991101, 991102
CHANNEL_A, CHANNEL_B = 991200, 991201
MSG_A, MSG_B, MSG_DM, MSG_A2 = 991300, 991301, 991302, 991303


@pytest.fixture(autouse=True)
def _fake_api(monkeypatch):
    """Scope the servers module per test without importing the real src.api."""
    fake = ModuleType("src.api")
    holder = {"servers": None}
    fake.get_servers = lambda: holder["servers"]
    # ``import src.api as api`` binds the parent package attribute first, so
    # replacing ``sys.modules`` alone is not enough once any other test module
    # in the process has imported the real API; the stub must own both.
    monkeypatch.setitem(sys.modules, "src.api", fake)
    monkeypatch.setattr(sys.modules["src"], "api", fake, raising=False)
    return holder


class _DB:
    def __init__(
        self, page_rows, channel_rows=None, bulk_fails=False, reverse_raises=False
    ):
        self.page_rows = page_rows
        self.channel_rows = channel_rows or []
        self.bulk_fails = bulk_fails
        self.reverse_raises = reverse_raises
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
    def __init__(self, db, *, deny_channels=(), deny_users=()):
        self._db = db
        self._setup_complete = True
        self.deny_channels = set(deny_channels)
        self.deny_users = set(deny_users)
        self.existence_calls = []
        self.reverse_calls = []
        self.get_channel_calls = []
        self.permission_calls = []

    def _get_manager(self):
        return self

    def channel_exists(self, channel_id):
        self.existence_calls.append(channel_id)
        return False

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(conversation_id)
        if self._db.reverse_raises:
            raise RuntimeError("reverse lookup down")
        return None

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((channel_id, user_id))
        return SimpleNamespace(server_id=SERVER)

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.permission_calls.append((user_id, server_id, permission, channel_id))
        if permission != "messages.read":
            return True
        return channel_id not in self.deny_channels and user_id not in self.deny_users


class _Messaging:
    def __init__(self, messages):
        self.messages = messages
        self._participant_svc = SimpleNamespace(is_participant=lambda conv, uid: True)

    def get_messages_by_ids(self, user_id, ids):
        return {int(m): self.messages[int(m)] for m in ids if int(m) in self.messages}

    def get_message(self, user_id, mid):
        return self.messages.get(int(mid))


def _rows():
    specs = [
        (MSG_A, CONV_A),
        (MSG_B, CONV_B),
        (MSG_DM, CONV_DM),
        (MSG_A2, CONV_A),
    ]
    return [
        {
            "id": 1000 + i,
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
        mid: SimpleNamespace(
            id=mid,
            content=f"m{mid}",
            author_id=42,
            created_at=1700000000001,
            conversation_id=conv,
        )
        for mid, conv in [
            (MSG_A, CONV_A),
            (MSG_B, CONV_B),
            (MSG_DM, CONV_DM),
            (MSG_A2, CONV_A),
        ]
    }


def _channel_rows(deleted_a=False):
    return [
        {
            "id": CHANNEL_A,
            "server_id": SERVER,
            "conversation_id": CONV_A,
            "deleted": 1 if deleted_a else 0,
        },
        {
            "id": CHANNEL_B,
            "server_id": SERVER,
            "conversation_id": CONV_B,
            "deleted": 0,
        },
    ]


def _run(holder, db, servers, user_id=USER):
    holder["servers"] = servers
    svc = BookmarkService(db, _Messaging(_messages()))
    return svc.get_bookmarks(user_id)


def test_one_bulk_in_query_replaces_per_conversation_lookups(_fake_api):
    """Call count + value: one bounded IN read, no per-row existence probes."""
    db = _DB(_rows(), _channel_rows())
    servers = _Servers(db, deny_channels={CHANNEL_B})

    got = _run(_fake_api, db, servers)

    # Row order is preserved; only the messages.read-denied channel row drops.
    assert [r["message_id"] for r in got] == [MSG_A, MSG_DM, MSG_A2]

    assert len(db.bulk_queries) == 1
    assert set(db.bulk_queries[0]) == {CONV_A, CONV_B, CONV_DM}
    assert len(db.bulk_queries[0]) <= 2 * 500
    # The old path paid two srv_channels SELECTs per distinct conversation.
    assert servers.existence_calls == []
    assert servers.reverse_calls == []
    assert servers.get_channel_calls == []
    # Viewer-specific verdict is still resolved once per proven channel.
    assert servers.permission_calls == [
        (USER, SERVER, "messages.read", CHANNEL_A),
        (USER, SERVER, "messages.read", CHANNEL_B),
    ]


def test_bulk_bindings_keep_verdicts_viewer_specific(_fake_api):
    db = _DB(_rows(), _channel_rows())
    servers = _Servers(db, deny_users={OTHER_USER})

    allowed = _run(_fake_api, db, servers, USER)
    denied = _run(_fake_api, db, servers, OTHER_USER)

    assert [r["message_id"] for r in allowed] == [MSG_A, MSG_B, MSG_DM, MSG_A2]
    # A denied viewer loses both channel rows but keeps the genuine DM row.
    assert [r["message_id"] for r in denied] == [MSG_DM]
    assert (OTHER_USER, SERVER, "messages.read", CHANNEL_A) in servers.permission_calls
    assert (OTHER_USER, SERVER, "messages.read", CHANNEL_B) in servers.permission_calls


def test_failed_bulk_read_falls_back_per_row_and_fails_closed(_fake_api):
    db = _DB(_rows(), _channel_rows(), bulk_fails=True, reverse_raises=True)
    servers = _Servers(db)

    assert _run(_fake_api, db, servers) == []
    assert len(db.bulk_queries) == 1
    # The per-row fallback ran and its failing reverse lookups deny the rows.
    assert servers.existence_calls
    assert servers.reverse_calls


def test_unproven_binding_falls_back_per_row_and_fails_closed(_fake_api):
    """A bulk read that cannot prove a row's binding must not win a verdict."""
    db = _DB(_rows(), _channel_rows(deleted_a=True), reverse_raises=True)
    servers = _Servers(db)

    got = _run(_fake_api, db, servers)

    # CONV_A's only channel row is tombstoned, so the bulk read cannot prove a
    # binding; the per-row fallback re-resolves it and its error denies those
    # rows, while the other conversations keep their order and verdicts.
    assert [r["message_id"] for r in got] == [MSG_B, MSG_DM]
    assert CONV_A in servers.existence_calls
    assert CONV_A in servers.reverse_calls


def test_bulk_query_binds_are_bounded():
    db = _DB([], [])
    servers = _Servers(db)
    ids = list(range(991500, 991500 + 600))

    bindings = BookmarkService._bulk_conversation_channel_bindings(servers, ids)

    assert len(db.bulk_queries) == 2
    # Each bounded IN list carries at most 500 ids; params bind both lists.
    assert all(len(q) <= 2 * 500 for q in db.bulk_queries)
    assert len(bindings) == 600
    assert all(bindings[cid] is None for cid in ids)
