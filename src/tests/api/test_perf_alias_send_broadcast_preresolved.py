"""Perf guard: a send must not re-probe channel resolution for broadcast.

After a successful REST send, ``_broadcast_message_create`` resolves the
fan-out audience through ``_resolve_recipients``, which used to probe
``get_channel(addressed_id, actor)`` again -- and, on a miss,
``channel_exists(addressed_id)`` -- even though the send route had already
resolved exactly that verdict in the same request:

* a direct channel-id send resolved the channel row (and its server id);
* a conversation-id alias send reverse-resolved the backing channel;
* a genuine DM/group send reverse-resolved to "no backing channel".

Each redundant probe is a membership/permission round trip
(``get_channel`` is a channel-row read plus member and ``channels.view``
checks; ``channel_exists`` is a second point read) paid on every send.

The route now hands its already-resolved verdict to the broadcast helper,
which skips both probes when the verdict was supplied and keeps the old
fail-closed probes when it was not (e.g. an unwired servers store).
For alias sends the pre-resolved backing channel id is also the id the
per-member ``channels.view`` walk checks, matching the direct spelling.

These tests pin probe call counts and audiences, not timings.
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.core.antispam as antispam
from src.api.routes.messages.messages_crud.broadcast import _resolve_recipients
from src.api.routes.messages.messages_crud.composer import MessagesCRUDRouter
from src.core import automod

pytestmark = pytest.mark.unit


class _CountingServers:
    """Servers fake recording every resolution probe."""

    def __init__(self, members=(2, 3, 9), viewers=(2, 9)):
        self._setup_complete = True
        self.members = list(members)
        self.viewers = set(viewers)
        self.get_channel_calls = []
        self.channel_exists_calls = []
        self.permission_channel_ids = []

    def get_channel(self, channel_id, actor_id):
        self.get_channel_calls.append(int(channel_id))
        return None

    def channel_exists(self, channel_id):
        self.channel_exists_calls.append(int(channel_id))
        return False

    def get_member_user_ids(self, server_id):
        return list(self.members)

    def has_permission(self, user_id, server_id, permission, channel_id):
        self.permission_channel_ids.append(int(channel_id))
        return user_id in self.viewers


class _CountingMessaging:
    def __init__(self, participants=(2, 9)):
        self.participants = list(participants)
        self.get_participants_calls = []

    def get_participants(self, actor_id, conversation_id):
        self.get_participants_calls.append(int(conversation_id))
        return [SimpleNamespace(user_id=uid) for uid in self.participants]


class _UnblockedRelationships:
    def get_all_blocked_ids(self, user_id):
        return []


def test_preresolved_alias_broadcast_skips_channel_probes(monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _CountingServers(members=(2, 3, 9), viewers=(2, 9))
    messaging = _CountingMessaging(participants=(2, 3, 9))

    ids, server_id = _resolve_recipients(
        servers,
        messaging,
        777,
        777,
        actor_id=2,
        preresolved_server_id=5001,
        preresolved_channel_id=10,
    )

    # Neither membership/view probe nor the existence probe ran: the send
    # route already resolved 777 -> channel 10 in server 5001.
    assert servers.get_channel_calls == []
    assert servers.channel_exists_calls == []
    # Audience is the channels.view-filtered member list of the BACKING
    # channel (10), not the conversation participant list.
    assert ids == [2, 9]
    assert server_id == 5001
    assert messaging.get_participants_calls == []
    assert servers.permission_channel_ids
    assert set(servers.permission_channel_ids) == {10}


def test_preresolved_dm_broadcast_skips_channel_probes(monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _CountingServers()
    messaging = _CountingMessaging(participants=(2, 9))

    ids, server_id = _resolve_recipients(
        servers,
        messaging,
        555,
        555,
        actor_id=2,
        preresolved_non_server=True,
    )

    assert servers.get_channel_calls == []
    assert servers.channel_exists_calls == []
    assert ids == [2, 9]
    assert server_id is None
    assert messaging.get_participants_calls == [555]


def test_unresolved_broadcast_still_probes_as_before(monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _CountingServers()
    messaging = _CountingMessaging(participants=(2, 9))

    ids, server_id = _resolve_recipients(servers, messaging, 555, 555, actor_id=2)

    # No pre-resolved verdict: the old fail-closed resolution runs intact.
    assert servers.get_channel_calls == [555]
    assert servers.channel_exists_calls == [555]
    assert ids == [2, 9]
    assert server_id is None


# ---------------------------------------------------------------------------
# Send-route wiring: the verdict primed during the send reaches broadcast.
# ---------------------------------------------------------------------------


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

    def get_conversation(self, conversation_id, user_id):
        return SimpleNamespace(conversation_type=self.conversation_type)

    def get_participant_ids(self, conversation_id):
        return [2, 9]

    def get_messages(self, user_id, conversation_id, limit=50):
        return []

    def send_message(self, **kwargs):
        return _Message()


class _Detector:
    def check_message(self, sender_id, recipient_id, content):
        return True, ""


class _Token:
    user_id = 2
    username = "me"
    avatar_url = "avatar"
    badges = ["badge"]


@pytest.fixture
def wired(monkeypatch):
    captured = {}

    async def _capture_broadcast(*args, **kwargs):
        captured.update(kwargs)

    def _pass(*args, **kwargs):
        return SimpleNamespace(passed=True, violations=[], actions_to_take=[])

    monkeypatch.setattr(automod, "check_message_fast", _pass)
    monkeypatch.setattr(automod, "schedule_ai_check", lambda *a, **k: None)
    monkeypatch.setattr(
        antispam, "get_dm_spam_detector", lambda: _Detector(), raising=False
    )
    monkeypatch.setattr(
        MessagesCRUDRouter, "_broadcast_message_create", _capture_broadcast
    )
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(api, "get_media", lambda: None)
    monkeypatch.setattr(api, "get_embeds", lambda: None)
    monkeypatch.setattr(api, "get_polls", lambda: None)
    return captured


def _wire(monkeypatch, servers, messaging):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)


def _body():
    return SimpleNamespace(
        content="hello", attachments=None, embeds=None, poll=None, reply_to_id=None
    )


@pytest.mark.asyncio
async def test_alias_send_hands_backing_channel_to_broadcast(wired, monkeypatch):
    _wire(monkeypatch, _Servers(), _Messaging(conversation_type="group"))

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("777", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    assert wired.get("preresolved_server_id") == 5
    assert wired.get("preresolved_channel_id") == 10
    assert wired.get("preresolved_non_server") in (None, False)


@pytest.mark.asyncio
async def test_direct_send_hands_resolved_channel_to_broadcast(wired, monkeypatch):
    _wire(monkeypatch, _Servers(), _Messaging(conversation_type="group"))

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("10", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    assert wired.get("preresolved_server_id") == 5
    assert wired.get("preresolved_channel_id") == 10
    assert wired.get("preresolved_non_server") in (None, False)


@pytest.mark.asyncio
async def test_dm_send_hands_non_server_verdict_to_broadcast(wired, monkeypatch):
    _wire(
        monkeypatch,
        _Servers(alias_info=None),
        _Messaging(conversation_type="dm"),
    )

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("555", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    assert wired.get("preresolved_server_id") in (None, 0)
    assert wired.get("preresolved_non_server") is True


@pytest.mark.asyncio
async def test_unwired_send_hands_no_verdict_to_broadcast(wired, monkeypatch):
    # An uninitialized store primes no alias verdict; broadcast must keep
    # its old fail-closed probes rather than trusting an absent verdict.
    _wire(
        monkeypatch,
        _Servers(setup_complete=False),
        _Messaging(conversation_type="dm"),
    )

    router = MessagesCRUDRouter()
    response = await router.send_channel_message("555", _body(), _Token())  # pyright: ignore[reportArgumentType]

    assert int(response.id) == 5001
    assert wired.get("preresolved_server_id") in (None, 0)
    assert wired.get("preresolved_non_server") in (None, False)
