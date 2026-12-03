"""Perf guard: the REST send route reuses its resolved channel for slowmode.

The send path resolves the target channel once (``_resolve_server_id`` stores it
in ``_channel_ctx``) and shares it with the automod/send helpers. The slowmode
gate was the one validation helper left out: it called ``check_channel_slowmode``
without the channel, so the manager re-ran ``get_channel`` -- an uncached
membership probe plus a view-permission check -- on every send.

These assertions are scalar call counts/argument values and deny/allow verdicts;
no timing measurements.
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.messages.messages_crud.composer import MessagesCRUDRouter
from src.core import automod
from src.core.servers.composer import ServersManager

pytestmark = pytest.mark.messaging


class _Channel:
    id = 10
    server_id = 55
    conversation_id = 777
    slowmode_seconds = 0


class _Message:
    id = 5001
    conversation_id = 777
    author_id = 2
    content = "hello"
    created_at = 1_700_000_000_000
    attachments = []
    embeds = []
    metadata = None


class _Servers:
    """Minimal servers proxy that emulates the manager's re-lookup behaviour."""

    def __init__(self):
        self.channel = _Channel()
        self.get_channel_calls = []
        self.slowmode_calls = []

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append((int(channel_id), int(user_id)))
        if int(channel_id) == self.channel.id:
            return self.channel
        return None

    def get_channel_conversation_id(self, channel_id):
        return self.channel.conversation_id

    def has_permission(self, *args, **kwargs):
        return True

    def is_timed_out(self, *args, **kwargs):
        return False

    def check_channel_slowmode(self, user_id, channel_id, channel=None):
        self.slowmode_calls.append(
            (int(user_id), int(channel_id), getattr(channel, "id", None))
        )
        if channel is None:
            # The real sub-manager resolves the channel authoritatively here.
            self.get_channel(channel_id, user_id)
        return None


class _Messaging:
    def send_message(self, **kwargs):
        return _Message()

    def get_conversation(self, channel_id, user_id):
        return None

    def get_messages(self, user_id, conversation_id, limit=50):
        return []


class _Token:
    user_id = 2
    username = "me"
    avatar_url = "avatar"
    badges = ["badge"]


@pytest.fixture
def wired_servers(monkeypatch):
    servers = _Servers()
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(api, "get_media", lambda: None)
    monkeypatch.setattr(api, "get_embeds", lambda: None)
    monkeypatch.setattr(api, "get_polls", lambda: None)

    def _pass(*args, **kwargs):
        return SimpleNamespace(passed=True, violations=[], actions_to_take=[])

    monkeypatch.setattr(automod, "check_message_fast", _pass)
    monkeypatch.setattr(automod, "schedule_ai_check", lambda *a, **k: None)

    async def _no_broadcast(*args, **kwargs):
        return None

    monkeypatch.setattr(MessagesCRUDRouter, "_broadcast_message_create", _no_broadcast)
    return servers


@pytest.mark.asyncio
async def test_send_resolves_channel_once_and_passes_it_to_slowmode(wired_servers):
    router = MessagesCRUDRouter()
    body = SimpleNamespace(
        content="hello", attachments=None, embeds=None, poll=None, reply_to_id=None
    )

    response = await router.send_channel_message("10", body, _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    assert wired_servers.get_channel_calls == [(10, 2)], (
        "send must not re-resolve the channel for the slowmode gate"
    )
    assert wired_servers.slowmode_calls == [(2, 10, 10)]


def test_public_servers_facade_forwards_resolved_channel():
    calls = []

    class _Inner:
        def check_channel_slowmode(self, user_id, channel_id, channel=None):
            calls.append((int(user_id), int(channel_id), getattr(channel, "id", None)))
            return 1.5

    manager = ServersManager.__new__(ServersManager)
    manager._manager = _Inner()
    resolved = SimpleNamespace(id=10)

    assert manager.check_channel_slowmode(2, 10, channel=resolved) == 1.5
    assert calls == [(2, 10, 10)]

    assert manager.check_channel_slowmode(2, 10) == 1.5
    assert calls == [(2, 10, 10), (2, 10, None)]
