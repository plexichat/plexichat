"""Perf guard: an alias send must not pay the DM-spam conversation probe.

The REST send route's no-server-id branch used to run the DM spam gate
before the alias automod gate. The spam gate's first step is
``messaging.get_conversation`` (a participant check plus a conversation
row read), and it then turns away unless the conversation is DM-typed.
A server channel's linked conversation is GROUP-typed, so on every
conversation-id alias send that probe could never fire the detector --
pure wasted queries before the alias gate reverse-resolved the backing
channel anyway.

The route now runs the alias automod gate first and runs DM spam only
when that gate primed no backing channel for the addressed id (genuine
DM/group, or an unwired store that early-returned). These tests pin
probe call counts and allow/block verdicts, not timings.
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.core.antispam as antispam
from src.api.routes.messages.messages_crud.composer import MessagesCRUDRouter
from src.core import automod

pytestmark = pytest.mark.unit


class _Channel:
    id = 10
    server_id = 5
    conversation_id = 777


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
    """Alias-capable fake: conversation 777 is backed by channel 10."""

    _ALIAS = {"id": 10, "server_id": 5}

    def __init__(self, alias_info=_ALIAS, setup_complete=True):
        self.alias_info = alias_info
        self._setup_complete = setup_complete
        self.by_conv_calls = []
        self.get_channel_calls = []

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append(int(channel_id))
        if int(channel_id) == 10 and self._setup_complete:
            return _Channel()
        return None

    def get_channel_by_conversation(self, conversation_id):
        self.by_conv_calls.append(int(conversation_id))
        return self.alias_info

    def get_channel_conversation_id(self, channel_id):
        return 777

    def has_permission(self, *args, **kwargs):
        return True

    def is_timed_out(self, *args, **kwargs):
        return False

    def check_channel_slowmode(self, user_id, channel_id, channel=None):
        return None


class _Messaging:
    def __init__(self, conversation_type="group"):
        self.conversation_type = conversation_type
        self.get_conversation_calls = []
        self.get_participant_calls = 0
        self.send_calls = []

    def get_conversation(self, conversation_id, user_id):
        self.get_conversation_calls.append(int(conversation_id))
        return SimpleNamespace(conversation_type=self.conversation_type)

    def get_participant_ids(self, conversation_id):
        self.get_participant_calls += 1
        return [2, 9]

    def get_messages(self, user_id, conversation_id, limit=50):
        return []

    def send_message(self, **kwargs):
        self.send_calls.append(kwargs)
        return _Message()


class _Detector:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.checks = 0

    def check_message(self, sender_id, recipient_id, content):
        self.checks += 1
        return self.allowed, "" if self.allowed else "spam"


class _Token:
    user_id = 2
    username = "me"
    avatar_url = "avatar"
    badges = ["badge"]


@pytest.fixture
def wired(monkeypatch):
    state = SimpleNamespace(servers=None, messaging=None, detector=_Detector())

    def _pass(*args, **kwargs):
        return SimpleNamespace(passed=True, violations=[], actions_to_take=[])

    monkeypatch.setattr(automod, "check_message_fast", _pass)
    monkeypatch.setattr(automod, "schedule_ai_check", lambda *a, **k: None)
    monkeypatch.setattr(
        antispam, "get_dm_spam_detector", lambda: state.detector, raising=False
    )

    async def _no_broadcast(*args, **kwargs):
        return None

    monkeypatch.setattr(MessagesCRUDRouter, "_broadcast_message_create", _no_broadcast)
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(api, "get_media", lambda: None)
    monkeypatch.setattr(api, "get_embeds", lambda: None)
    monkeypatch.setattr(api, "get_polls", lambda: None)
    return state


def _wire(state, monkeypatch, servers, messaging):
    state.servers = servers
    state.messaging = messaging
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)


def _body():
    return SimpleNamespace(
        content="hello", attachments=None, embeds=None, poll=None, reply_to_id=None
    )


@pytest.mark.asyncio
async def test_alias_send_never_probes_dm_spam_conversation(wired, monkeypatch):
    servers = _Servers()
    messaging = _Messaging(conversation_type="group")
    _wire(wired, monkeypatch, servers, messaging)

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("777", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    # The alias automod gate reverse-resolved 777 -> channel 10 exactly once.
    assert servers.by_conv_calls == [777]
    # The DM-spam gate's conversation probe (participant check + row read)
    # is skipped entirely: a GROUP server-channel conversation can never
    # trip the DM-only detector.
    assert messaging.get_conversation_calls == []
    assert wired.detector.checks == 0
    assert messaging.send_calls[0]["conversation_id"] == 777


@pytest.mark.asyncio
async def test_genuine_dm_send_still_runs_dm_spam(wired, monkeypatch):
    servers = _Servers(alias_info=None)
    messaging = _Messaging(conversation_type="dm")
    _wire(wired, monkeypatch, servers, messaging)

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("555", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    # No backing channel: the reverse lookup still runs once, and the DM
    # spam gate still probes the conversation and consults the detector.
    assert servers.by_conv_calls == [555]
    assert messaging.get_conversation_calls == [555]
    assert wired.detector.checks == 1


@pytest.mark.asyncio
async def test_unwired_store_send_still_runs_dm_spam(wired, monkeypatch):
    # An uninitialized servers store makes the alias automod gate
    # early-return without priming a backing channel; DM spam must still
    # run exactly as before (fail-open on the store, gated by messaging).
    servers = _Servers(setup_complete=False)
    messaging = _Messaging(conversation_type="dm")
    _wire(wired, monkeypatch, servers, messaging)

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("555", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    assert messaging.get_conversation_calls == [555]
    assert wired.detector.checks == 1
