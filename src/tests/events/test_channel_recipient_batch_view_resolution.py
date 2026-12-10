"""PERF: the channel-event audience resolves ``channels.view`` in one batch.

``resolve_channel_event_recipients`` used to ask ``has_permission`` once per
server member for every channel-scoped gateway event (typing, reaction, read
receipt, poll, pins, bulk delete ...). The servers module exposes the set-based
``get_channel_view_user_ids`` resolver -- the same one the notification fan-out
and message broadcast already use for this exact question -- so the roster is
now resolved with one bounded call, and the per-member walk is only the
fallback for modules without the bulk API or a failing bulk read.

Assertions are scalar: call counts, the batch arguments and the resolved
recipient list.
"""

from types import SimpleNamespace

import pytest

import src.api as api

from src.core.events.gateway_emit import (
    clear_channel_recipient_cache,
    resolve_channel_event_recipients,
)

CHANNEL = 333
GUILD = 222
ACTOR = 1


@pytest.fixture(autouse=True)
def _threads_unavailable(monkeypatch):
    """Force the private-thread fast path off so the server branch is hit."""
    from src.core import threads

    monkeypatch.setattr(threads, "is_setup", lambda: False)


class _BatchedServers:
    """Server source exposing the set-based channel-view resolver."""

    def __init__(self, members, viewers):
        self.members = list(members)
        self.viewers = set(viewers)
        self.batch_calls = []
        self.perm_calls = 0
        self.batch_error = None

    def get_channel(self, cid, actor_id):
        return SimpleNamespace(server_id=GUILD)

    def get_member_user_ids(self, sid):
        return list(self.members)

    def has_permission(self, uid, sid, permission, cid):
        self.perm_calls += 1
        return uid in self.viewers

    def get_channel_view_user_ids(self, user_ids, sid, cid):
        self.batch_calls.append((list(user_ids), sid, cid))
        if self.batch_error is not None:
            raise self.batch_error
        return set(self.viewers)


class _LegacyServers:
    """Server source predating the bulk resolver: per-member walk only."""

    def __init__(self, members, viewers):
        self.members = list(members)
        self.viewers = set(viewers)
        self.perm_calls = 0

    def get_channel(self, cid, actor_id):
        return SimpleNamespace(server_id=GUILD)

    def get_member_user_ids(self, sid):
        return list(self.members)

    def has_permission(self, uid, sid, permission, cid):
        self.perm_calls += 1
        return uid in self.viewers


def _wire(monkeypatch, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: None)
    monkeypatch.setattr(api, "get_relationships", lambda: None)
    clear_channel_recipient_cache()
    return resolve_channel_event_recipients


def test_server_audience_uses_one_batched_channel_view_resolution(monkeypatch):
    servers = _BatchedServers(members=[1, 2, 3, 4], viewers={2, 3})
    resolve = _wire(monkeypatch, servers)

    assert resolve(CHANNEL, guild_id=GUILD, actor_id=ACTOR) == [2, 3]

    assert servers.batch_calls == [([1, 2, 3, 4], GUILD, CHANNEL)]
    assert servers.perm_calls == 0, "per-member permission walk must not run"


def test_batched_resolution_failure_falls_back_to_per_member_walk(monkeypatch):
    servers = _BatchedServers(members=[1, 2, 3], viewers={2})
    servers.batch_error = RuntimeError("bulk resolver unavailable")
    resolve = _wire(monkeypatch, servers)

    assert resolve(CHANNEL, guild_id=GUILD, actor_id=ACTOR) == [2]
    assert servers.perm_calls == 3


def test_legacy_servers_module_keeps_per_member_walk(monkeypatch):
    servers = _LegacyServers(members=[1, 2, 3], viewers={3})
    resolve = _wire(monkeypatch, servers)

    assert resolve(CHANNEL, guild_id=GUILD, actor_id=ACTOR) == [3]
    assert servers.perm_calls == 3


def test_empty_batch_verdict_fails_closed(monkeypatch):
    servers = _BatchedServers(members=[1, 2, 3], viewers=set())
    resolve = _wire(monkeypatch, servers)

    assert resolve(CHANNEL, guild_id=GUILD, actor_id=ACTOR) == []
    assert servers.perm_calls == 0
