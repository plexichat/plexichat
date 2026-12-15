"""Perf guard: a delete must not re-probe channel resolution for broadcast.

A single delete emits two broadcasts -- a tombstone ``MESSAGE_UPDATE`` and
a ``MESSAGE_DELETE`` -- and both resolved their fan-out audience through
``_resolve_recipients``, which re-probed ``get_channel(addressed_id,
actor)`` (plus ``channel_exists`` on a miss) even though the delete
route's ``_require_channel_view`` gate had already resolved exactly that
verdict in the same request: the direct channel row, the backing channel
behind a conversation-id alias, or the genuine-DM/group negative. That
paid the probe twice per delete, once per broadcast.

The gate now returns its verdict (conclusively proved only, mirroring the
edit gate) and the route hands the scalars to both broadcast helpers,
which skip both probes when a verdict was supplied and keep the old
fail-closed probes when it was not. For alias deletes the member walk now
checks the BACKING channel id, matching the direct spelling -- the same
audience the edit route produces for an alias edit.

Measured with counting fakes: a direct delete paid get_channel 3x before
(gate + UPDATE resolver + DELETE resolver) -> 1x after; an alias delete
paid the gate probes plus 2x (get_channel+channel_exists on the alias)
before -> gate probes only after; a DM delete paid 3x (get_channel +
channel_exists) before -> 1x after. These tests pin probe counts and
audiences, not timings. They mirror
``test_perf_edit_broadcast_preresolved.py`` for the delete path.

The tombstone UPDATE and the DELETE used to be two separately scheduled
broadcasts, so even with the channel verdict reused, each task re-ran
``_resolve_recipients`` with identical arguments: the bulk
``channels.view`` verdict over the whole roster (or the DM
participant/block walk) was paid twice per delete. The route now calls
``_broadcast_message_delete_pair``, which resolves the audience once and
dispatches both events to it. These tests also pin that single
resolution (``get_channel_view_user_ids`` called once per delete).
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.api.websocket as ws_module
import src.api.routes.messages.helpers as helpers
from src.api.routes.messages.messages_crud import broadcast as broadcast_mod
from src.api.routes.messages.messages_crud.delete import DeleteMixin
from src.api.routes.messages.messages_crud.retrieve import _require_channel_view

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


class _Message:
    def __init__(self, conversation_id=777):
        self.id = 5001
        self.conversation_id = conversation_id
        self.author_id = 2
        self.content = "to delete"
        self.created_at = 1_700_000_000_000
        self.attachments = []
        self.metadata = None


class _Messaging:
    def __init__(self, conversation_id=777):
        self.conversation_id = conversation_id
        self.delete_calls = []
        self.participant_calls = []

    def get_message(self, user_id, message_id):
        return _Message(self.conversation_id)

    def delete_message(self, user_id, message_id, hard_delete=False):
        self.delete_calls.append((user_id, message_id))
        return True

    def get_participants(self, actor_id, conversation_id):
        self.participant_calls.append(int(conversation_id))
        return [SimpleNamespace(user_id=uid) for uid in (2, 9)]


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
def captured(monkeypatch):
    calls = {"pair": [], "update": [], "delete": []}

    async def _capture_pair(self, *args, **kwargs):
        calls["pair"].append((args, kwargs))

    async def _capture_update(self, *args, **kwargs):
        calls["update"].append(kwargs)

    async def _capture_delete(self, *args, **kwargs):
        calls["delete"].append(kwargs)

    monkeypatch.setattr(
        broadcast_mod.BroadcastMixin, "_broadcast_message_delete_pair", _capture_pair
    )
    monkeypatch.setattr(
        broadcast_mod.BroadcastMixin, "_broadcast_message_update", _capture_update
    )
    monkeypatch.setattr(
        broadcast_mod.BroadcastMixin, "_broadcast_message_delete", _capture_delete
    )
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(api, "get_polls", lambda: None)
    monkeypatch.setattr(api, "get_reactions", lambda: None)
    monkeypatch.setattr(
        helpers,
        "_message_to_response",
        lambda *a, **k: SimpleNamespace(content="x", deleted=False),
    )
    return calls


def _wire(monkeypatch, servers, messaging):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: messaging)


# ---------------------------------------------------------------------------
# Gate verdicts: the gate returns what it proved, raises exactly as before.
# ---------------------------------------------------------------------------


def test_gate_returns_direct_channel_verdict():
    servers = _Servers()
    verdict = _require_channel_view(10, 2, servers)
    assert verdict["direct"] is True
    assert verdict["channel_id"] == 10
    assert verdict["server_id"] == 5
    assert verdict["non_server"] is False
    assert servers.get_channel_calls == [10]
    assert servers.reverse_calls == []


def test_gate_returns_alias_backing_channel_verdict():
    servers = _Servers()
    verdict = _require_channel_view(777, 2, servers)
    assert verdict["direct"] is False
    assert verdict["channel_id"] == 10
    assert verdict["server_id"] == 5
    assert servers.get_channel_calls == [777, 10]
    assert servers.reverse_calls == [777]


def test_gate_returns_genuine_dm_negative_verdict():
    servers = _Servers(alias_info=None)
    verdict = _require_channel_view(555, 2, servers)
    assert verdict["non_server"] is True
    assert verdict["server_id"] is None
    assert servers.get_channel_calls == [555]
    assert servers.channel_exists_calls == [555]
    assert servers.reverse_calls == [555]


def test_gate_without_reverse_or_exists_proves_no_verdict():
    class _BareStore:
        def get_channel(self, channel_id, user_id):
            return None

    # No reverse/exists authority to prove a DM negative: no verdict, so
    # the broadcast resolvers keep their fail-closed probes.
    assert _require_channel_view(555, 2, _BareStore()) is None


# ---------------------------------------------------------------------------
# Route wiring: gate verdict reaches BOTH broadcasts.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_direct_delete_hands_verdict_to_both_broadcasts(captured, monkeypatch):
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)
    _wire(monkeypatch, servers, messaging)

    result = await DeleteMixin().delete_message("10", "5001", _Token())

    assert result.success is True
    assert messaging.delete_calls == [(2, 5001)]
    # One pair broadcast (replaces the old separate UPDATE+DELETE calls,
    # whose resolvers are also asserted unused) carrying the gate verdict.
    assert len(captured["pair"]) == 1
    assert captured["update"] == []
    assert captured["delete"] == []
    _args, kwargs = captured["pair"][0]
    assert kwargs.get("preresolved_server_id") == 5
    assert kwargs.get("preresolved_channel_id") == 10
    assert kwargs.get("preresolved_non_server") in (None, False)
    # One get_channel total: the gate's. The pair broadcast resolver reuses
    # its verdict instead of re-probing.
    assert servers.get_channel_calls == [10]
    assert servers.channel_exists_calls == []


@pytest.mark.asyncio
async def test_alias_delete_hands_backing_channel_to_both_broadcasts(
    captured, monkeypatch
):
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)
    _wire(monkeypatch, servers, messaging)

    result = await DeleteMixin().delete_message("777", "5001", _Token())

    assert result.success is True
    assert len(captured["pair"]) == 1
    assert captured["update"] == []
    assert captured["delete"] == []
    _args, kwargs = captured["pair"][0]
    assert kwargs.get("preresolved_server_id") == 5
    assert kwargs.get("preresolved_channel_id") == 10
    # Gate only: get_channel(alias) miss + channel_exists(alias) miss +
    # reverse + backing grant. Before this, each broadcast resolver added
    # another get_channel(777)+channel_exists(777) pair.
    assert servers.get_channel_calls == [777, 10]
    assert servers.channel_exists_calls == [777]


@pytest.mark.asyncio
async def test_dm_delete_hands_non_server_verdict_to_both_broadcasts(
    captured, monkeypatch
):
    servers = _Servers(alias_info=None)
    messaging = _Messaging(conversation_id=555)
    _wire(monkeypatch, servers, messaging)

    result = await DeleteMixin().delete_message("555", "5001", _Token())

    assert result.success is True
    assert len(captured["pair"]) == 1
    assert captured["update"] == []
    assert captured["delete"] == []
    _args, kwargs = captured["pair"][0]
    assert kwargs.get("preresolved_server_id") in (None, 0)
    assert kwargs.get("preresolved_non_server") is True
    # channel_exists ran once (the gate); neither broadcast adds a probe.
    assert servers.channel_exists_calls == [555]
    assert servers.get_channel_calls == [555]


# ---------------------------------------------------------------------------
# Broadcast forwarding: preresolved verdicts skip the resolver's probes.
# ---------------------------------------------------------------------------


class _RecordingDispatcher:
    def __init__(self):
        self.dispatched = []

    async def dispatch_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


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
async def test_delete_broadcast_with_verdict_skips_probes(recording_ws, monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_delete(
        5001,
        777,
        777,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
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
async def test_delete_broadcast_without_verdict_still_probes(recording_ws, monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_delete(
        5001,
        777,
        777,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
    )
    await _drain()

    # No verdict supplied: the old fail-closed resolution runs intact.
    assert servers.get_channel_calls == [777]
    assert servers.channel_exists_calls == [777]
    assert len(recording_ws.dispatched) == 1


# ---------------------------------------------------------------------------
# Pair broadcast: one delete resolves its audience once, not twice.
# ---------------------------------------------------------------------------


def _tombstone():
    return SimpleNamespace(
        model_dump=lambda: {"id": "5001", "content": "to delete", "deleted": True}
    )


def _event_type_names(dispatched):
    names = []
    for event, _recipients in dispatched:
        event_type = getattr(event, "event_type", None)
        names.append(getattr(event_type, "value", event_type))
    return names


@pytest.mark.asyncio
async def test_delete_pair_resolves_viewers_once(recording_ws, monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_delete_pair(
        _tombstone(),
        5001,
        777,
        777,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
        preresolved_server_id=5,
        preresolved_channel_id=10,
    )
    await _drain()

    # Exactly one bulk channels.view resolution for both events; before the
    # pair helper the UPDATE and DELETE tasks each paid one.
    assert servers.viewer_channel_ids == [10]
    assert servers.get_channel_calls == []
    assert servers.channel_exists_calls == []
    assert _event_type_names(recording_ws.dispatched) == [
        "MESSAGE_UPDATE",
        "MESSAGE_DELETE",
    ]
    assert [list(r) for _e, r in recording_ws.dispatched] == [[2, 9], [2, 9]]


@pytest.mark.asyncio
async def test_delete_pair_without_tombstone_dispatches_only_delete_once(
    recording_ws, monkeypatch
):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers()
    messaging = _Messaging(conversation_id=777)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_delete_pair(
        None,
        5001,
        777,
        777,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
        preresolved_server_id=5,
        preresolved_channel_id=10,
    )
    await _drain()

    assert servers.viewer_channel_ids == [10]
    assert _event_type_names(recording_ws.dispatched) == ["MESSAGE_DELETE"]


@pytest.mark.asyncio
async def test_delete_pair_dm_resolves_participants_once(recording_ws, monkeypatch):
    monkeypatch.setattr(api, "get_relationships", lambda: _UnblockedRelationships())
    servers = _Servers(alias_info=None)
    messaging = _Messaging(conversation_id=555)

    mixin = broadcast_mod.BroadcastMixin()
    await mixin._broadcast_message_delete_pair(
        _tombstone(),
        5001,
        555,
        555,
        servers,
        messaging,
        SimpleNamespace(user_id=2),
        preresolved_non_server=True,
    )
    await _drain()

    assert messaging.participant_calls == [555]
    assert servers.get_channel_calls == []
    assert servers.channel_exists_calls == []
    assert servers.viewer_channel_ids == []
    assert _event_type_names(recording_ws.dispatched) == [
        "MESSAGE_UPDATE",
        "MESSAGE_DELETE",
    ]
    assert [list(r) for _e, r in recording_ws.dispatched] == [[2, 9], [2, 9]]
