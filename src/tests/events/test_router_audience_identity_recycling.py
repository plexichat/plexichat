"""Recycled object identity must not replay a stale audience verdict.

``EventRouter`` memoizes its fully resolved DM-participant and presence
audiences in bounded, copy-safe caches. The memo keys folded in
``id(self)`` / ``id(source)`` as integer "source and router guards". Those
integers do not pin the objects, so once a router or one of its sources is
collected CPython may hand its address to a new object. A burst in the same
conversation / for the same subject would then hit the stale entry and replay
another source's recipient list -- a stale *authorization verdict* (who is
allowed to receive a private DM/presence event) with no per-recipient re-check
at this layer.

The regression forces the address collision deterministically by patching
``id`` so a fresh router/source reports the recycled address of the warmed one.
Before the fix the stale audience is served; after the fix the key carries a
stable, non-recycled identity and the audience is resolved afresh.
"""

import builtins

import pytest

from src.core.events.router import (
    EventRouter,
    clear_dm_participant_cache,
    clear_presence_audience_cache,
)

CHANNEL = 501
ACTOR = 10
SUBJECT = 77


class _Messaging:
    def __init__(self, by_channel=None):
        self.by_channel = by_channel or {}
        self.calls = 0

    def get_participant_ids(self, channel_id):
        self.calls += 1
        return list(self.by_channel.get(channel_id, []))


class _Relationships:
    def __init__(self, blocked=None, friends=None):
        self.blocked = blocked or {}
        self.friends = friends or {}
        self.bulk_calls = 0
        self.block_calls = 0

    def get_all_blocked_ids_bulk(self, ids):
        self.bulk_calls += 1
        return {int(uid): list(self.blocked.get(int(uid), [])) for uid in ids}

    def get_all_blocked_ids(self, user_id):
        self.block_calls += 1
        return list(self.blocked.get(int(user_id), []))

    def get_friend_ids(self, user_id):
        return list(self.friends.get(int(user_id), []))


class _Servers:
    def __init__(self, shared=None):
        self.shared = shared or {}
        self.calls = 0

    def get_all_shared_member_ids(self, user_id):
        self.calls += 1
        return list(self.shared.get(int(user_id), []))


@pytest.fixture(autouse=True)
def _clean_caches():
    clear_dm_participant_cache()
    clear_presence_audience_cache()
    yield
    clear_dm_participant_cache()
    clear_presence_audience_cache()


def _recycle_ids(monkeypatch, pairs):
    """Make each new object report the address of its warmed predecessor."""
    real_id = builtins.id
    aliases = {real_id(new): real_id(old) for old, new in pairs}

    def recycled(obj):
        return aliases.get(real_id(obj), real_id(obj))

    monkeypatch.setattr(builtins, "id", recycled)


def test_recycled_dm_router_identity_cannot_replay_another_source(monkeypatch):
    relationships = _Relationships()
    first_source = _Messaging({CHANNEL: [10, 20]})
    first_router = EventRouter(
        relationships_module=relationships, messaging_module=first_source
    )
    assert first_router._get_dm_participant_ids(CHANNEL, ACTOR) == [10, 20]

    second_source = _Messaging({CHANNEL: [40, 50]})
    second_router = EventRouter(
        relationships_module=relationships, messaging_module=second_source
    )

    _recycle_ids(
        monkeypatch,
        [(first_source, second_source), (first_router, second_router)],
    )
    assert second_router._get_dm_participant_ids(CHANNEL, ACTOR) == [40, 50]
    assert second_source.calls == 1


def test_recycled_presence_router_identity_cannot_replay_another_source(
    monkeypatch,
):
    first_rel = _Relationships()
    first_servers = _Servers({SUBJECT: [1, 2]})
    first_router = EventRouter(
        relationships_module=first_rel, servers_module=first_servers
    )
    assert first_router._get_presence_recipients(SUBJECT) == [1, 2]

    second_rel = _Relationships()
    second_servers = _Servers({SUBJECT: [3, 4]})
    second_router = EventRouter(
        relationships_module=second_rel, servers_module=second_servers
    )

    _recycle_ids(
        monkeypatch,
        [
            (first_rel, second_rel),
            (first_servers, second_servers),
            (first_router, second_router),
        ],
    )
    assert second_router._get_presence_recipients(SUBJECT) == [3, 4]
    assert second_servers.calls == 1
