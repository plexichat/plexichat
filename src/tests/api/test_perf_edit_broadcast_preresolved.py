"""Perf guard: an edit must not re-probe channel resolution for broadcast.

After a successful REST edit, ``_broadcast_message_update`` resolved its
fan-out audience through ``_resolve_recipients``, which probed
``get_channel(addressed_id, actor)`` again -- and, on a miss,
``channel_exists(addressed_id)`` -- even though the edit route's
channel-view gate had already resolved exactly that verdict in the same
request:

* a direct channel-id edit resolved the channel row (and its server id);
* a conversation-id alias edit reverse-resolved the backing channel and
  required a live grant on it;
* a genuine DM/group edit reverse-resolved to "no backing channel".

Each redundant probe is a membership/permission round trip paid on every
edit, and the direct case additionally paid a second ``get_channel(cid)``
in the route body itself (for ``server_id``/timeout) after the gate had
already fetched the row.

The gate now returns its verdict and the route hands the scalars to the
broadcast helper, which skips both probes when a verdict was supplied and
keeps the old fail-closed probes when it was not. For alias edits the
member walk now checks the BACKING channel id, matching the direct
spelling instead of the DM participant fallback -- the same audience the
send route produces.

These tests pin probe call counts and audiences, not timings. They mirror
``test_perf_alias_send_broadcast_preresolved.py`` for the edit path.
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.api.websocket as ws_module
from src.api.routes.messages.messages_crud import broadcast as broadcast_mod
from src.api.routes.messages.messages_crud.composer import MessagesCRUDRouter
from src.api.routes.messages.messages_crud.edit import _require_edit_channel_view
from src.core import automod

pytestmark = pytest.mark.unit


class _Channel:
    id = 10
    server_id = 5
    conversation_id = 777


class _Servers:
    """Counting servers fake: channel 10 in server 5, aliased by conv 777."""

    _ALIAS = {"id": 10, "server_id": 5}

    def __init__(self, alias_info=_ALIAS):
        self.alias_info = alias_info
        self._setup_complete = True
        self.get_channel_calls = []
        self.channel_exists_calls = []
        self.reverse_calls = []
        self.viewer_channel_ids = []

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append(int(channel_id))
        return _Channel() if int(channel_id) == 10 else None

    def channel_exists(self, channel_id):
        self.channel_exists_calls.append(int(channel_id))
        return int(channel_id) == 10

    def get_channel_by_conversation(self, conversation_id):
        self.reverse_calls.append(int(conversation_id))
        if int(conversation_id) == 777:
            return self.alias_info
        return None

    def get_channel_conversation_id(self, channel_id):
        return 777 if int(channel_id) == 10 else None

    def get_member_user_ids(self, server_id):
        return [2, 3, 9]

    def get_channel_view_user_ids(self, member_ids, server_id, channel_id):
        self.viewer_channel_ids.append(int(channel_id))
        return {2, 9}

    def has_permission(self, *args, **kwargs):
        return True

    def is_timed_out(self, *args, **kwargs):
        return False


class _Message:
    def __init__(self, conversation_id=777):
        self.id = 5001
        self.conversation_id = conversation_id
        self.author_id = 2
        self.content = "edited"
        self.created_at = 1_700_000_000_000
        self.attachments = []
        self.embeds = []
        self.metadata = None


class _Messaging:
    def __init__(self, conversation_id=777):
        self.conversation_id = conversation_id

    def get_message(self, user_id, message_id):
        return _Message(self.conversation_id)

    def edit_message(self, user_id, message_id, content, expected_edited_at=None):
        return _Message(self.conversation_id)

    def get_messages(self, user_id, conversation_id, limit=50):
        return []

    def get_participants(self, actor_id, conversation_id):
        return [SimpleNamespace(user_id=uid) for uid in (2, 9)]

    def get_participant_ids(self, conversation_id):
        return [2, 9]


class _Token:
    user_id = 2
    token_type = "user"
    username = "me"
    avatar_url = "avatar"
    badges = ["badge"]


class _UnblockedRelationships:
    def get_all_blocked_ids(self, user_id):
        return []


@pytest.fixture
def wired(monkeypatch):
    captured = {}

    async def _capture_broadcast(*args, **kwargs):
        captured.update(kwargs)
        captured["_args"] = args

    def _pass(*args, **kwargs):
        return SimpleNamespace(passed=True, violations=[], actions_to_take=[])

    monkeypatch.setattr(automod, "check_message_fast", _pass)
    monkeypatch.setattr(automod, "schedule_ai_check", lambda *a, **k: None)
    monkeypatch.setattr(
        MessagesCRUDRouter, "_broadcast_message_update", _capture_broadcast
    )
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(api, "get_media", lambda: None)
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    return captured


def _wire(monkeypatch, servers, messaging):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)


def _body():
    return SimpleNamespace(content="edited", expected_edited_at=None)


# ---------------------------------------------------------------------------
# Gate verdicts: the gate returns what it proved, raises exactly as before.
# ---------------------------------------------------------------------------


def test_gate_returns_direct_channel_verdict():
    servers = _Servers()
    verdict = _require_edit_channel_view(10, 777, 2, servers)
    assert verdict["direct"] is True
    assert verdict["channel_id"] == 10
    assert verdict["server_id"] == 5
    assert verdict["non_server"] is False
    assert servers.get_channel_calls == [10]
    assert servers.reverse_calls == []


def test_gate_returns_alias_backing_channel_verdict():
    servers = _Servers()
    verdict = _require_edit_channel_view(777, 777, 2, servers)
    assert verdict["direct"] is False
    assert verdict["channel_id"] == 10
    assert verdict["server_id"] == 5
    assert servers.get_channel_calls == [777, 10]


def test_gate_returns_genuine_dm_negative_verdict():
    servers = _Servers(alias_info=None)
    verdict = _require_edit_channel_view(555, 555, 2, servers)
    assert verdict["non_server"] is True
    assert verdict["server_id"] is None
    assert servers.get_channel_calls == [555]
    assert servers.channel_exists_calls == [555]


def test_gate_without_reverse_or_exists_proves_no_verdict():
    class _BareStore:
        def get_channel(self, channel_id, user_id):
            return None

    # No reverse/exists authority to prove a DM negative: no verdict, so
    # the broadcast resolver keeps its fail-closed probes.
    assert _require_edit_channel_view(555, 555, 2, _BareStore()) is None


# ---------------------------------------------------------------------------
# Route wiring: gate verdict reaches broadcast; direct row is not re-fetched.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_direct_edit_reuses_gate_channel_and_hands_verdict_to_broadcast(
    wired, monkeypatch
):
    servers = _Servers()
    _wire(monkeypatch, servers, _Messaging(conversation_id=777))

    router = MessagesCRUDRouter()
    response = await router.edit_message("10", "5001", _body(), _Token())

    assert response.content == "edited"
    assert wired.get("preresolved_server_id") == 5
    assert wired.get("preresolved_channel_id") == 10
    assert wired.get("preresolved_non_server") in (None, False)
    # One get_channel total: the gate's. The route body and the broadcast
    # resolver both reuse its verdict instead of re-probing.
    assert servers.get_channel_calls == [10]
    assert servers.channel_exists_calls == []


@pytest.mark.asyncio
async def test_alias_edit_hands_backing_channel_to_broadcast(wired, monkeypatch):
    servers = _Servers()
    _wire(monkeypatch, servers, _Messaging(conversation_id=777))

    router = MessagesCRUDRouter()
    response = await router.edit_message("777", "5001", _body(), _Token())

    assert response.content == "edited"
    assert wired.get("preresolved_server_id") == 5
    assert wired.get("preresolved_channel_id") == 10
    assert wired.get("preresolved_non_server") in (None, False)
    # Gate: get_channel(alias) miss + live grant on backing channel 10.
    # The route's server_id probe of the alias spelling is preserved; the
    # broadcast itself receives the backing verdict and probes nothing.
    assert servers.get_channel_calls == [777, 10, 777]
    assert servers.channel_exists_calls == []


@pytest.mark.asyncio
async def test_dm_edit_hands_non_server_verdict_to_broadcast(wired, monkeypatch):
    servers = _Servers(alias_info=None)
    _wire(monkeypatch, servers, _Messaging(conversation_id=555))

    router = MessagesCRUDRouter()
    response = await router.edit_message("555", "5001", _body(), _Token())

    assert response.content == "edited"
    assert wired.get("preresolved_server_id") in (None, 0)
    assert wired.get("preresolved_non_server") is True
    # channel_exists ran once (the gate); broadcast adds no second probe.
    assert servers.channel_exists_calls == [555]


# ---------------------------------------------------------------------------
# Broadcast forwarding: preresolved verdicts skip the resolver's probes.
# ---------------------------------------------------------------------------


class _RecordingDispatcher:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


def _fake_response():
    return SimpleNamespace(
        model_dump=lambda: {"id": "5001", "channel_id": "10", "content": "edited"}
    )


async def _drain():
    import asyncio

    for _ in range(5):
        await asyncio.sleep(0)
    pending = [
        t
        for t in asyncio.all_tasks()
        if t is not asyncio.current_task() and not t.done()
    ]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


@pytest.fixture
def recording_ws(monkeypatch):
    dispatcher = _RecordingDispatcher()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)
    return dispatcher


@pytest.mark.asyncio
async def test_update_broadcast_with_verdict_skips_probes(recording_ws, monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_update(
        _fake_response(),
        777,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
        conversation_id=777,
        preresolved_server_id=5,
        preresolved_channel_id=10,
    )
    await _drain()

    assert servers.get_channel_calls == []
    assert servers.channel_exists_calls == []
    assert len(recording_ws.dispatched) == 1
    event, recipients = recording_ws.dispatched[0]
    # Audience is the channels.view-filtered member list of the BACKING
    # channel (10), not the conversation participant list.
    assert recipients == [2, 9]
    assert servers.viewer_channel_ids == [10]


@pytest.mark.asyncio
async def test_update_broadcast_without_verdict_still_probes(
    recording_ws, monkeypatch
):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_update(
        _fake_response(),
        777,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
        conversation_id=777,
    )
    await _drain()

    # No verdict supplied: the old fail-closed resolution runs intact.
    assert servers.get_channel_calls == [777]
    assert servers.channel_exists_calls == [777]
    assert len(recording_ws.dispatched) == 1
