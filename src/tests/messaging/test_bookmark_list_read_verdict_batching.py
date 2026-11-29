"""PERF: bookmark listing batches the viewer's ``messages.read`` verdicts.

``BookmarkService.get_bookmarks`` already batches message rows, pins,
attachments and the viewer-independent ``srv_channels`` binding. The remaining
hot path was the viewer-specific grant: one ``has_permission`` walk per distinct
conversation on the page (each resolving base roles and channel overrides).
A 200-row page spanning 200 channels paid 200 near-identical authorisation
resolves. The verdicts now come from one bounded ``get_permissions_batch`` call
per server, with the original per-channel gate kept as a fail-closed fallback.

Run with: pytest src/tests/messaging/test_bookmark_list_read_verdict_batching.py -q -n 0
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.core.messaging.services.bookmarks import BookmarkService

pytestmark = pytest.mark.unit

USER = 887001
SERVER = 88
CONV_BASE = 887100
CHANNEL_BASE = 887300
MSG_BASE = 887500


class _DB:
    def __init__(self, page_rows, channel_rows):
        self.page_rows = page_rows
        self.channel_rows = channel_rows
        self.channel_queries = []

    def fetch_all(self, query, params=None):
        params = tuple(params or ())
        if "FROM user_bookmarks" in query:
            return [dict(r) for r in self.page_rows]
        if "FROM srv_channels" in query:
            self.channel_queries.append(params)
            wanted = set(params)
            return [
                dict(r)
                for r in self.channel_rows
                if int(r["id"]) in wanted or int(r["conversation_id"]) in wanted
            ]
        return []

    def fetch_one(self, query, params=None):
        return None


class _Servers:
    def __init__(self, db, *, deny_channels=(), batch_raises=False, omit_channels=()):
        self._db = db
        self._setup_complete = True
        self.deny_channels = set(deny_channels)
        self.omit_channels = set(omit_channels)
        self.batch_raises = batch_raises
        self.batch_calls = []
        self.permission_calls = []
        self.existence_calls = []
        self.reverse_calls = []
        self.get_channel_calls = []
        self.role_handler = SimpleNamespace(get_permissions_batch=self._get_batch)

    def _get_manager(self):
        return self

    def _get_batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        if self.batch_raises:
            raise RuntimeError("permission store down")
        return {
            int(cid): {"messages.read": int(cid) not in self.deny_channels}
            for cid in channel_ids
            if int(cid) not in self.omit_channels
        }

    def channel_exists(self, channel_id):
        self.existence_calls.append(channel_id)
        return False

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(conversation_id)
        return None

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((channel_id, user_id))
        return SimpleNamespace(server_id=SERVER)

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.permission_calls.append((user_id, server_id, permission, channel_id))
        return channel_id not in self.deny_channels


class _Messaging:
    def __init__(self, messages):
        self.messages = messages
        self._participant_svc = SimpleNamespace(is_participant=lambda conv, uid: True)

    def get_messages_by_ids(self, user_id, ids):
        return {int(m): self.messages[int(m)] for m in ids if int(m) in self.messages}

    def get_message(self, user_id, mid):
        return self.messages.get(int(mid))


def _page(n):
    rows = []
    channels = []
    messages = {}
    for i in range(n):
        conv = CONV_BASE + i
        channel = CHANNEL_BASE + i
        mid = MSG_BASE + i
        rows.append(
            {
                "id": 1000 + i,
                "user_id": USER,
                "message_id": mid,
                "conversation_id": conv,
                "label": None,
                "created_at": 1700000000000 + i,
            }
        )
        channels.append(
            {"id": channel, "server_id": SERVER, "conversation_id": conv, "deleted": 0}
        )
        messages[mid] = SimpleNamespace(
            id=mid,
            content=f"m{i}",
            author_id=42,
            created_at=1700000000001,
            conversation_id=conv,
        )
    return rows, channels, messages


def _run(n, **server_kwargs):
    rows, channels, messages = _page(n)
    db = _DB(rows, channels)
    servers = _Servers(db, **server_kwargs)
    svc = BookmarkService(db, _Messaging(messages))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(api, "get_servers", lambda: servers)
        got = svc.get_bookmarks(USER)
    return got, servers, db


def test_read_verdict_query_count_is_flat_as_page_grows():
    counts = {}
    for n in (3, 40):
        got, servers, _ = _run(n)
        assert len(got) == n
        counts[n] = len(servers.batch_calls)

    # Before: one messages.read lookup per distinct conversation (3, 40).
    # After: one bounded bulk call regardless of page size.
    assert counts[3] == counts[40] == 1, counts
    assert set(servers.batch_calls[0][2]) == {
        CHANNEL_BASE + i for i in range(40)
    }


def test_bulk_path_does_not_fall_back_to_per_channel_lookups():
    _, servers, _ = _run(8)
    assert servers.permission_calls == []
    assert servers.get_channel_calls == []
    assert servers.existence_calls == []
    assert servers.reverse_calls == []


def test_bulk_deny_drops_only_denied_rows():
    denied_channel = CHANNEL_BASE + 2
    got, servers, _ = _run(6, deny_channels={denied_channel})
    assert len(got) == 5
    assert MSG_BASE + 2 not in {r["message_id"] for r in got}
    assert len(servers.batch_calls) == 1
    assert servers.permission_calls == []


def test_failed_bulk_read_falls_back_to_authoritative_per_channel_gate():
    # A transient failure must keep the original fail-closed gate rather than
    # silently granting (or dropping) every row.
    got, servers, _ = _run(5, batch_raises=True)
    assert len(got) == 5
    assert len(servers.permission_calls) == 5
