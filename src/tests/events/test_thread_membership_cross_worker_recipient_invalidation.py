"""Thread membership writes must retire warm channel-event audiences on every worker.

``_invalidate_thread_audience_caches`` used to clear only the writer's local
``_channel_recipient_cache``. On a multi-worker deployment every sibling kept
serving its warm recipient list (typing / reactions / read receipts) until its
own TTL expired. The resolver already folds the shared RBAC server epoch into
the cache key, so the fix also bumps that epoch, which retires the stale
audience on all workers at once. These tests use only in-process stubs -- no
real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.database as db
import src.core.events.gateway_emit as ge
import src.core.servers.channel_access_cache as cac
from src.core.threads.manager.membership import ThreadMembershipMixin

SERVER = 8081


class _SharedCounter:
    """In-memory stand-in for the shared RBAC epoch bus."""

    def __init__(self):
        self.servers = {}
        self.users = {}
        self.bump_calls = 0
        self.fail = False

    def bump(self, sid, uid):
        self.bump_calls += 1
        if self.fail:
            raise RuntimeError("shared epoch bus unavailable")
        sid = int(sid)
        self.servers[sid] = self.servers.get(sid, 0) + 1
        u = 0
        if uid is not None:
            key = (sid, int(uid))
            self.users[key] = self.users.get(key, 0) + 1
            u = self.users[key]
        return (self.servers[sid], u)

    def read(self, sid, uid):
        sid = int(sid)
        s = self.servers.get(sid, 0)
        u = self.users.get((sid, int(uid)), 0) if uid is not None else 0
        return (s, u)


@pytest.fixture
def two_workers(monkeypatch):
    bus = _SharedCounter()
    # Two independent workers sharing one epoch bus: a bump observed by the
    # writer must be visible to the reader on its very next version() read.
    writer = cac.ChannelAccessCache(shared_epochs=bus)
    reader = cac.ChannelAccessCache(shared_epochs=bus)
    monkeypatch.setattr(cac, "_channel_access_cache", writer)
    # The bump helper also clears a few response namespaces; stub that so the
    # test stays in-process and asserts only scalar/attribute outcomes.
    monkeypatch.setattr(db, "invalidate_pattern", lambda *a, **k: 0)
    clears = []
    monkeypatch.setattr(ge, "clear_channel_recipient_cache", lambda: clears.append(1))
    return bus, writer, reader, clears


def test_thread_write_bump_reaches_sibling_worker(two_workers):
    bus, writer, reader, clears = two_workers
    before = reader.version(SERVER, 0)[0]

    ThreadMembershipMixin._invalidate_thread_audience_caches(SERVER)

    assert clears == [1]                            # local L1 still evicted
    assert bus.bump_calls == 1                      # cross-worker bump published
    assert reader.version(SERVER, 0)[0] > before    # sibling sees the new version


def test_thread_write_still_clears_locally_on_broadcast_failure(two_workers):
    bus, writer, reader, clears = two_workers
    bus.fail = True

    ThreadMembershipMixin._invalidate_thread_audience_caches(SERVER)

    assert clears == [1]                            # fail closed locally
    assert bus.bump_calls == 1
