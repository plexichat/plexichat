"""Batched channels.view resolution for the channel-member broadcast audience.

The fan-out used to call ``has_permission`` once per member of the server
roster. It now resolves the whole audience with one ``get_channel_view_user_ids``
call, keeping the identical recipient set and order. These tests pin the
returned rows/values, the single bulk call, and the unchanged legacy fallback.
"""

from types import SimpleNamespace

import pytest

from src.api.routes.messages.messages_crud.broadcast import _resolve_recipients
from src.core.servers.manager.channel_audience_cache import (
    invalidate_channel_audience_cache,
)

SERVER = 8123
CHANNEL = 8124
ACTOR = 9001


@pytest.fixture(autouse=True)
def _clear_audience_cache():
    invalidate_channel_audience_cache()
    yield
    invalidate_channel_audience_cache()


class _BulkServers:
    def __init__(self, members, viewers):
        self.members = list(members)
        self.viewers = set(viewers)
        self.bulk_calls = []
        self.perm_calls = []

    def get_channel(self, channel_id, actor_id):
        return SimpleNamespace(server_id=SERVER)

    def get_member_user_ids(self, sid):
        return list(self.members)

    def get_channel_view_user_ids(self, user_ids, sid, cid):
        self.bulk_calls.append((list(user_ids), sid, cid))
        return {uid for uid in user_ids if uid in self.viewers}

    def has_permission(self, uid, sid, permission, channel_id):
        self.perm_calls.append((uid, sid, permission, channel_id))
        raise AssertionError("per-member permission lookup must not run on bulk path")


def test_bulk_resolver_returns_same_recipients_in_member_order():
    servers = _BulkServers([1, 2, 3, 4], {2, 4})
    ids, sid = _resolve_recipients(servers, None, CHANNEL, CHANNEL, ACTOR)
    assert ids == [2, 4]
    assert sid == SERVER
    assert len(servers.bulk_calls) == 1
    assert servers.bulk_calls[0] == ([1, 2, 3, 4], SERVER, CHANNEL)
    assert servers.perm_calls == []


def test_bulk_resolver_keeps_channel_scope_and_denies_everyone():
    servers = _BulkServers([5, 6, 7], set())
    ids, sid = _resolve_recipients(servers, None, CHANNEL, CHANNEL, ACTOR)
    assert ids == []
    assert sid == SERVER
    assert servers.bulk_calls[0][1:] == (SERVER, CHANNEL)
    assert servers.perm_calls == []


class _LegacyServers:
    def __init__(self, members, viewers):
        self.members = list(members)
        self.viewers = set(viewers)
        self.perm_calls = []

    def get_channel(self, channel_id, actor_id):
        return SimpleNamespace(server_id=SERVER)

    def get_member_user_ids(self, sid):
        return list(self.members)

    def has_permission(self, uid, sid, permission, channel_id):
        self.perm_calls.append((uid, sid, permission, channel_id))
        return uid in self.viewers


def test_legacy_servers_without_bulk_api_keep_original_verdicts():
    servers = _LegacyServers([11, 12, 13], {12, 13})
    ids, sid = _resolve_recipients(servers, None, CHANNEL, CHANNEL, ACTOR)
    assert ids == [12, 13]
    assert sid == SERVER
    assert len(servers.perm_calls) == 3
    assert servers.perm_calls[0] == (11, SERVER, "channels.view", CHANNEL)


class _FailingBulkServers(_BulkServers):
    def get_channel_view_user_ids(self, user_ids, sid, cid):
        self.bulk_calls.append((list(user_ids), sid, cid))
        raise RuntimeError("bulk store unavailable")

    def has_permission(self, uid, sid, permission, channel_id):
        self.perm_calls.append((uid, sid, permission, channel_id))
        return uid in self.viewers


def test_failed_bulk_read_falls_back_without_widening_audience():
    servers = _FailingBulkServers([21, 22, 23], {21, 23})
    ids, sid = _resolve_recipients(servers, None, CHANNEL, CHANNEL, ACTOR)
    assert ids == [21, 23]
    assert sid == SERVER
    assert len(servers.bulk_calls) == 1
    assert len(servers.perm_calls) == 3
