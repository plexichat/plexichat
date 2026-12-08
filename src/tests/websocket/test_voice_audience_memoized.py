"""Voice channel audience is memoized per channel, not re-walked per frame.

``VoiceHandler._get_typing_recipient_ids`` resolves the audience for every
VOICE_SPEAKING / VOICE_STATE_UPDATE frame by listing all server members and
running a full ``get_channel`` visibility check per member. Speaking frames
are keepalive traffic, so a burst in a large channel repeated that walk for
every frame — the sibling typing resolver caches its viewer set, this one
did not. The viewer set is now memoized sender-agnostically per
(servers module, server, channel): the sender strip and the two-way block
filter still run on every read, so a warm entry widens nothing.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.websocket.handlers import voice as voice_handlers
from src.api.websocket.handlers.voice import VoiceHandler

ACTOR = 12345
OTHER = 777
THIRD = 888
CHANNEL = 55
SERVER = 7


class CountingServers:
    """Servers double that counts member-list and visibility walk work."""

    def __init__(self, members, server_id=SERVER):
        self.server_id = server_id
        self.members = list(members)
        self.get_channel_calls = 0
        self.get_member_calls = 0

    def get_member_user_ids(self, server_id, exclude_user_id=None):
        self.get_member_calls += 1
        return [m for m in self.members if m != exclude_user_id]

    def get_channel(self, channel_id, user_id):
        self.get_channel_calls += 1
        return SimpleNamespace(server_id=self.server_id)


class _Relationships:
    """Mutable two-way block double (block set can change between reads)."""

    _setup_complete = True
    _manager = object()

    def __init__(self):
        self.blocked = {}

    def get_all_blocked_ids(self, user_id):
        return list(self.blocked.get(int(user_id), ()))


@pytest.fixture(autouse=True)
def _fresh_voice_audience_cache():
    voice_handlers.clear_voice_audience_cache()
    yield
    voice_handlers.clear_voice_audience_cache()


def test_second_resolution_reuses_cached_viewer_set(monkeypatch):
    """A repeat resolution pays no member walk; sender strip is per-read."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = CountingServers(members=[ACTOR, OTHER, THIRD])
    handler = VoiceHandler(servers_module=servers)

    # Cold: include_self keeps the actor (voice-state path).
    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=True
    ) == [ACTOR, OTHER, THIRD]
    assert servers.get_member_calls == 1
    assert servers.get_channel_calls == 3

    # Warm: same walk must not repeat, but the speaking path still strips
    # whichever sender is asking.
    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=False
    ) == [OTHER, THIRD]
    assert handler._get_typing_recipient_ids(
        OTHER, CHANNEL, SERVER, include_self=False
    ) == [ACTOR, THIRD]
    assert servers.get_member_calls == 1
    assert servers.get_channel_calls == 3


def test_block_filter_applies_per_read_on_warm_cache(monkeypatch):
    """A block created after the cache warmed still withholds on the next read."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = CountingServers(members=[ACTOR, OTHER, THIRD])
    handler = VoiceHandler(servers_module=servers)

    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=False
    ) == [OTHER, THIRD]

    relationships.blocked[ACTOR] = [THIRD]
    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=False
    ) == [OTHER]
    # Still served from the warmed viewer set -- no second walk.
    assert servers.get_member_calls == 1
    assert servers.get_channel_calls == 3


def test_non_int_member_ids_never_enter_audience():
    """Malformed member ids are rejected before the visibility check/cache."""
    servers = CountingServers(members=["05", True, OTHER, THIRD])
    handler = VoiceHandler(servers_module=servers)

    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=True
    ) == [OTHER, THIRD]
    # "05" and True never reached get_channel (no int() laundering to 5/1).
    assert servers.get_channel_calls == 2


def test_distinct_servers_authorities_do_not_share_cache():
    """Same (server, channel) ids on another authority resolve independently."""
    first = CountingServers(members=[ACTOR, OTHER])
    second = CountingServers(members=[ACTOR, THIRD])

    assert VoiceHandler(servers_module=first)._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=False
    ) == [OTHER]
    assert VoiceHandler(servers_module=second)._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=False
    ) == [THIRD]
    assert second.get_member_calls == 1
    assert second.get_channel_calls == 2


class BulkServers(CountingServers):
    """Servers double exposing the set-based ``channels.view`` resolver."""

    def __init__(
        self,
        members,
        viewers=None,
        *,
        bulk_error=None,
        bulk_result=None,
        server_id=SERVER,
    ):
        super().__init__(members, server_id=server_id)
        self.viewers = set(members if viewers is None else viewers)
        self.bulk_error = bulk_error
        self.bulk_result = bulk_result
        self.bulk_calls = []

    def get_channel_view_user_ids(self, user_ids, server_id, channel_id):
        self.bulk_calls.append((list(user_ids), server_id, channel_id))
        if self.bulk_error is not None:
            raise self.bulk_error
        if self.bulk_result is not None:
            return self.bulk_result
        return {uid for uid in user_ids if uid in self.viewers}


def test_bulk_view_resolution_replaces_member_walk(monkeypatch):
    """The cold audience is resolved in one bulk call, not one per member."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = BulkServers(members=[ACTOR, OTHER, THIRD], viewers={ACTOR, THIRD})
    handler = VoiceHandler(servers_module=servers)

    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=True
    ) == [ACTOR, THIRD]
    assert servers.bulk_calls == [([ACTOR, OTHER, THIRD], SERVER, CHANNEL)]
    assert servers.get_channel_calls == 0
    assert servers.get_member_calls == 1


def test_bulk_view_empty_verdict_is_not_a_fallback(monkeypatch):
    """A real empty collection is a verdict: no per-member walk follows."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = BulkServers(members=[ACTOR, OTHER], viewers=set())
    handler = VoiceHandler(servers_module=servers)

    assert (
        handler._get_typing_recipient_ids(ACTOR, CHANNEL, SERVER, include_self=True)
        == []
    )
    assert servers.get_channel_calls == 0


def test_bulk_view_failure_falls_back_to_member_walk(monkeypatch):
    """A raising bulk resolver must not empty the audience: walk per member."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = BulkServers(
        members=[ACTOR, OTHER, THIRD], bulk_error=RuntimeError("permission store down")
    )
    handler = VoiceHandler(servers_module=servers)

    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=True
    ) == [ACTOR, OTHER, THIRD]
    assert servers.get_channel_calls == 3


def test_bulk_view_malformed_reply_falls_back_to_member_walk(monkeypatch):
    """A non-collection reply (mock auto-attribute) is not an empty verdict."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = BulkServers(members=[ACTOR, OTHER], bulk_result=object())
    handler = VoiceHandler(servers_module=servers)

    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=True
    ) == [ACTOR, OTHER]
    assert servers.get_channel_calls == 2


def test_non_int_member_ids_never_reach_bulk_resolver(monkeypatch):
    """Malformed member ids are rejected before the int()-coercing bulk call."""
    relationships = _Relationships()
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    servers = BulkServers(members=["05", True, OTHER, THIRD])
    handler = VoiceHandler(servers_module=servers)

    assert handler._get_typing_recipient_ids(
        ACTOR, CHANNEL, SERVER, include_self=True
    ) == [OTHER, THIRD]
    assert servers.bulk_calls[0][0] == [OTHER, THIRD]
