"""REGRESSION: GET /users/@me/last-chat must apply the per-channel read gate.

``get_last_chat`` used to authorize with ``is_participant`` only. For a server
channel that check is seeded from parent-server membership, so a member denied
``messages.read`` on a private channel could still read that conversation's
last-message id via ``GET /users/@me/last-chat``. The single-channel unread
route and ``GET /users/@me/unread`` already require a live channel view plus
``messages.read``; this pins the same fail-closed gate on the last-chat read
(both cache and DB paths) while leaving genuine DM/group participation intact.

Run with: pytest -n 0 -q src/tests/messaging/test_last_chat_get_view_gate.py
"""

from __future__ import annotations

import pytest

from src.core.messaging.services.last_chat import LastChatService

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER = 42
CHANNEL = 6000
CONVERSATION = 7000
MSG = 5000
SERVER = 7

# ``user_last_chat`` row in schema order.
_LAST_CHAT_ROW = (1, USER, CONVERSATION, MSG, 0, 1700000000000)


class _DB:
    def __init__(self, one):
        self._one = one
        self.executed = []

    def fetch_one(self, query, params=()):
        return self._one

    def fetch_all(self, query, params=()):
        return []

    def execute(self, query, params=(), auto_commit=True):
        self.executed.append((query, params))

        class _Cursor:
            rowcount = 1

            def close(self):
                pass

        return _Cursor()


class _Participants:
    """Server membership seeds participation regardless of messages.read."""

    def is_participant(self, conversation_id, user_id):
        return True


class _ChannelStore:
    """Wired store: the conversation resolves to a private server channel."""

    def __init__(self, has_read):
        self._has_read = has_read

    def channel_exists(self, channel_id):
        return channel_id == CHANNEL

    def get_channel_by_conversation(self, conversation_id):
        if conversation_id == CONVERSATION:
            return {"id": CHANNEL, "server_id": SERVER}
        return None

    def get_channel(self, channel_id, user_id):
        return {"id": CHANNEL, "server_id": SERVER}

    def has_permission(self, user_id, server_id, permission, channel_id):
        return permission == "messages.read" and bool(self._has_read)


class _DMStore:
    """Wired store where the conversation is a genuine DM (no channel row)."""

    def channel_exists(self, channel_id):
        return False

    def get_channel_by_conversation(self, conversation_id):
        return None


@pytest.fixture
def servers(monkeypatch):
    holder = {"store": None}

    # Patch the resolver directly: monkeypatching sys.modules['src.api'] is
    # unreliable when another test has already imported src.api.
    monkeypatch.setattr(
        LastChatService,
        "_get_servers_module",
        staticmethod(lambda: holder["store"]),
    )

    def _set(store):
        holder["store"] = store

    return _set


def _patch_cache(monkeypatch, cached=None):
    import src.core.messaging.services.last_chat as mod

    deleted = []
    monkeypatch.setattr(mod, "cache_get", lambda key: cached)
    monkeypatch.setattr(mod, "cache_set", lambda key, value, ttl=None: None)
    monkeypatch.setattr(mod, "cache_delete", lambda key: deleted.append(key))
    return deleted


def _svc(db):
    return LastChatService(db, _Participants())


def test_db_path_denies_when_messages_read_denied(servers, monkeypatch):
    """Pre-fix: participation alone returned the row; must now be dropped."""
    _patch_cache(monkeypatch)
    servers(_ChannelStore(has_read=False))
    db = _DB(_LAST_CHAT_ROW)

    assert _svc(db).get_last_chat(USER) is None
    assert any("DELETE FROM user_last_chat" in q for q, _ in db.executed)


def test_cache_path_denies_when_messages_read_denied(servers, monkeypatch):
    cached = {
        "conversation_id": CONVERSATION,
        "last_message_id": MSG,
        "scroll_position": 0,
        "updated_at": 1700000000000,
    }
    deleted = _patch_cache(monkeypatch, cached=cached)
    servers(_ChannelStore(has_read=False))

    assert _svc(_DB(None)).get_last_chat(USER) is None
    assert deleted == [f"last_chat:{USER}"]


def test_channel_id_alias_also_denied(servers, monkeypatch):
    """The channel-id spelling of the id must be gated too."""
    _patch_cache(monkeypatch)
    servers(_ChannelStore(has_read=False))
    row = (1, USER, CHANNEL, MSG, 0, 1700000000000)

    assert _svc(_DB(row)).get_last_chat(USER) is None


def test_messages_read_granted_still_returns(servers, monkeypatch):
    """Control: a live grant keeps the response shape unchanged."""
    _patch_cache(monkeypatch)
    servers(_ChannelStore(has_read=True))

    data = _svc(_DB(_LAST_CHAT_ROW)).get_last_chat(USER)

    assert data["conversation_id"] == CONVERSATION
    assert data["last_message_id"] == MSG
    assert data["scroll_position"] == 0
    assert data["updated_at"] == 1700000000000


def test_genuine_dm_still_allowed(servers, monkeypatch):
    """Control: DM participation semantics are untouched."""
    _patch_cache(monkeypatch)
    servers(_DMStore())

    data = _svc(_DB(_LAST_CHAT_ROW)).get_last_chat(USER)

    assert data is not None
    assert data["conversation_id"] == CONVERSATION
