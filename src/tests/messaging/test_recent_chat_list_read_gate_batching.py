"""PERF: recent-chat listing must batch its per-row ``messages.read`` gate.

``LastChatService.get_recent_chats`` builds one row per recent conversation.
Each row that is backed by a server channel is gated through
``_conversation_read_allowed``, which resolves the backing channel and asks for
a live ``messages.read`` verdict. The gate is correct (01c4e67a8) but was
evaluated once per row: a page of N channel conversations issued one
``get_channel`` plus one ``has_permission`` lookup per row, and each
``has_permission`` resolves the owner, membership, roles and channel overrides.

The fix resolves the whole page's verdicts with ONE bounded
``role_handler.get_permissions_batch`` call per server, keyed by the strict-int
backing channel id, and lets the same fail-closed gate read from that map.
These tests pin the query count and, crucially, that no conversation becomes
visible that the old per-row gate would have dropped.

Run with::

    pytest src/tests/messaging/test_recent_chat_list_read_gate_batching.py -q -n 0
"""

import sys
from types import ModuleType, SimpleNamespace

import pytest

from src.core.messaging.services.last_chat import LastChatService

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

USER = 42
SERVER = 7
BASE_CHANNEL = 6000
BASE_CONVERSATION = 9000


class _DB:
    """A page of recent-chat rows; the fake store ignores the SQL LIMIT."""

    def __init__(self, conversation_ids):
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

    def fetch_all(self, query, params=None):
        if "FROM user_recent_chats" in query:
            return [dict(r) for r in self.rows]
        return []

    def fetch_one(self, query, params=None):
        return None


class _ParticipantSvc:
    def is_participant(self, conversation_id, user_id):
        return True


class _Servers:
    """Counts the old per-row gate and the new bulk verdict resolution.

    ``alias`` makes conversation ids differ from backing channel ids, so the
    batch must bind the channel ids, not the page's conversation ids.
    """

    def __init__(
        self, *, deny_read=(), raises_batch=False, no_batch=False, alias=False
    ):
        self.deny_read = set(deny_read)
        self.raises_batch = raises_batch
        self.no_batch = no_batch
        self.alias = alias
        self.has_permission_calls = []
        self.get_channel_calls = []
        self.batch_calls = []

    def channel_exists(self, channel_id):
        return (
            not self.alias
            and isinstance(channel_id, int)
            and not isinstance(channel_id, bool)
        )

    def get_channel_by_conversation(self, conversation_id):
        if not self.alias:
            return None
        try:
            cid = int(conversation_id)
        except (TypeError, ValueError):
            return None
        return {"id": cid - 3000, "server_id": SERVER}

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((channel_id, user_id))
        return SimpleNamespace(server_id=SERVER)  # membership + channels.view

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.has_permission_calls.append((user_id, server_id, permission, channel_id))
        try:
            cid = int(channel_id)
        except (TypeError, ValueError):
            return False
        return permission != "messages.read" or cid not in self.deny_read

    @property
    def role_handler(self):
        if self.no_batch:
            raise AttributeError("no bulk resolver on alternate backend")
        return SimpleNamespace(get_permissions_batch=self._get_permissions_batch)

    def _get_permissions_batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        if self.raises_batch:
            raise RuntimeError("bulk permission store unavailable")
        return {
            int(cid): {"messages.read": int(cid) not in self.deny_read}
            for cid in channel_ids
        }


@pytest.fixture(autouse=True)
def _fake_api(monkeypatch):
    """Inject a minimal ``src.api``; the service resolves servers lazily."""
    fake = ModuleType("src.api")
    holder = {"servers": None}
    fake.get_servers = lambda: holder["servers"]
    # ``import src.api as api`` binds the parent package attribute first, so
    # replacing ``sys.modules`` alone is not enough once any other test module
    # in the process has imported the real API; the stub must own both.
    monkeypatch.setitem(sys.modules, "src.api", fake)
    monkeypatch.setattr(sys.modules["src"], "api", fake, raising=False)
    return holder


def _run(holder, servers, conversation_ids):
    holder["servers"] = servers
    svc = LastChatService(_DB(conversation_ids), _ParticipantSvc())
    return svc.get_recent_chats(USER, limit=len(conversation_ids))


def test_read_gate_query_count_is_flat_as_page_grows(_fake_api):
    counts = {}
    # MAX_HISTORY caps a real page at 10; these sizes stay inside that cap.
    for n in (2, 6, 10):
        conv_ids = [BASE_CHANNEL + i for i in range(n)]
        servers = _Servers()
        result = _run(_fake_api, servers, conv_ids)
        assert len(result) == n

        # After: one bulk verdict call; zero per-row has_permission lookups.
        assert len(servers.batch_calls) == 1, servers.batch_calls
        assert set(servers.batch_calls[0][2]) == set(conv_ids)
        counts[n] = len(servers.has_permission_calls)

    # Before the fix this was N messages.read lookups: 2, 6, 10.
    assert counts == {2: 0, 6: 0, 10: 0}, counts


def test_bulk_verdicts_still_drop_only_the_denied_channels(_fake_api):
    servers = _Servers(deny_read={BASE_CHANNEL + 1})
    result = _run(_fake_api, servers, [BASE_CHANNEL, BASE_CHANNEL + 1])

    assert [row["conversation_id"] for row in result] == [BASE_CHANNEL]
    assert servers.has_permission_calls == []


def test_alias_conversations_batch_the_backing_channel_ids(_fake_api):
    servers = _Servers(alias=True, deny_read={BASE_CHANNEL})
    result = _run(_fake_api, servers, [BASE_CONVERSATION, BASE_CONVERSATION + 1])

    # Both rows resolve to backing channels; the batch binds those ids, never
    # the conversation ids, and only the denied backing channel's row is dropped.
    assert set(servers.batch_calls[0][2]) == {BASE_CHANNEL, BASE_CHANNEL + 1}
    assert [row["conversation_id"] for row in result] == [BASE_CONVERSATION + 1]


def test_missing_bulk_resolver_falls_back_to_the_original_gate(_fake_api):
    """Alternate servers modules without the bulk API keep the exact old gate."""
    servers = _Servers(no_batch=True, deny_read={BASE_CHANNEL + 1})
    result = _run(_fake_api, servers, [BASE_CHANNEL, BASE_CHANNEL + 1])

    assert [row["conversation_id"] for row in result] == [BASE_CHANNEL]
    # Old behaviour: one per-row messages.read check for each channel.
    assert len(servers.has_permission_calls) == 2


def test_bulk_failure_falls_back_without_widening_access(_fake_api):
    servers = _Servers(raises_batch=True, deny_read={BASE_CHANNEL})
    result = _run(_fake_api, servers, [BASE_CHANNEL])

    assert result == []
    assert len(servers.has_permission_calls) == 1  # original gate still denies


def test_unparseable_conversation_ids_are_never_bound_or_trusted(_fake_api):
    """Malformed ids never enter the batch IN-list and never win a verdict."""
    servers = _Servers()
    result = _run(_fake_api, servers, [BASE_CHANNEL, True, "not-an-int", None, -1])

    assert set(servers.batch_calls[0][2]) == {BASE_CHANNEL}
    assert [row["conversation_id"] for row in result] == [BASE_CHANNEL]
