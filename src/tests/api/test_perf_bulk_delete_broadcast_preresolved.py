"""Perf guard: bulk delete must not re-probe the channel for its broadcast.

``bulk_delete_messages`` runs the same ``_require_channel_view`` gate as the
single-delete route, which already resolves the channel verdict in the same
request. It then discarded that verdict and re-probed
``get_channel(cid, actor)`` solely to derive ``guild_id`` for the
``MESSAGE_DELETE_BULK`` emit -- a duplicate channel-row / membership /
``channels.view`` walk for every direct server-channel bulk delete.

When the gate conclusively proved a DIRECT grant on the addressed channel
(``channel_id == cid`` with a ``server_id``), the route now hands that
``server_id`` straight to the emit and skips the second probe. Alias, DM and
unproven verdicts keep the existing probe exactly as before: an alias
addressed bulk delete still emits with ``guild_id=None`` (the URL id is the
conversation alias, not a channel id, and the downstream resolver treats it
as a non-server channel), so no audience or routing scope changes.

Measured with counting fakes: a direct bulk delete paid ``get_channel`` 2x
before (gate + route re-probe) -> 1x after. These tests pin probe counts and
emit arguments, not timings. They mirror
``test_perf_delete_broadcast_preresolved.py`` for the bulk path.
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.core.events.gateway_emit as gateway_emit
from src.api.routes.messages.messages_crud.delete import DeleteMixin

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


class _Messaging:
    def delete_messages_bulk(self, user_id, cid, message_ids):
        return list(message_ids)


class _Token:
    user_id = 2
    token_type = "user"
    username = "me"
    avatar_url = "avatar"
    badges = ["badge"]


@pytest.fixture
def emitted(monkeypatch):
    calls = []

    def _capture(**kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(gateway_emit, "emit_message_delete_bulk", _capture)
    return calls


def _wire(monkeypatch, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())


async def _bulk_delete(channel_id):
    return await DeleteMixin().bulk_delete_messages(
        channel_id, SimpleNamespace(message_ids=[5001]), _Token()
    )


@pytest.mark.asyncio
async def test_direct_bulk_delete_reuses_gate_verdict_for_guild(emitted, monkeypatch):
    servers = _Servers()
    _wire(monkeypatch, servers)

    result = await _bulk_delete("10")

    assert result.success is True
    assert emitted == [
        {
            "channel_id": 10,
            "message_ids": [5001],
            "guild_id": 5,
            "actor_id": 2,
        }
    ]
    # One get_channel total: the gate's. Before this, the route re-probed
    # get_channel(10) after the gate to derive guild_id.
    assert servers.get_channel_calls == [10]
    assert servers.channel_exists_calls == []


@pytest.mark.asyncio
async def test_alias_bulk_delete_keeps_existing_probe_and_scope(
    emitted, monkeypatch
):
    servers = _Servers()
    _wire(monkeypatch, servers)

    result = await _bulk_delete("777")

    assert result.success is True
    # Unchanged scope: the emit still addresses the URL alias with no guild,
    # exactly as before (the verdict's backing channel is NOT substituted).
    assert emitted == [
        {
            "channel_id": 777,
            "message_ids": [5001],
            "guild_id": None,
            "actor_id": 2,
        }
    ]
    # Gate probes (alias miss + reverse + backing grant) plus the route's
    # preserved get_channel(alias) miss.
    assert servers.get_channel_calls == [777, 10, 777]


@pytest.mark.asyncio
async def test_dm_bulk_delete_keeps_existing_probe_and_scope(emitted, monkeypatch):
    servers = _Servers(alias_info=None)
    _wire(monkeypatch, servers)

    result = await _bulk_delete("555")

    assert result.success is True
    assert emitted == [
        {
            "channel_id": 555,
            "message_ids": [5001],
            "guild_id": None,
            "actor_id": 2,
        }
    ]
    # Gate probe plus the route's preserved miss.
    assert servers.get_channel_calls == [555, 555]


class _BareStore:
    """No channel_exists / reverse authority: the gate proves no verdict."""

    _setup_complete = True

    def __init__(self):
        self.get_channel_calls = []

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls.append(int(channel_id))
        return None


@pytest.mark.asyncio
async def test_unproven_verdict_bulk_delete_keeps_probe(emitted, monkeypatch):
    servers = _BareStore()
    _wire(monkeypatch, servers)

    result = await _bulk_delete("555")

    assert result.success is True
    assert emitted == [
        {
            "channel_id": 555,
            "message_ids": [5001],
            "guild_id": None,
            "actor_id": 2,
        }
    ]
    # No conclusive verdict: gate probe + the route's fail-closed re-probe.
    assert servers.get_channel_calls == [555, 555]
