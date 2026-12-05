"""Cross-worker typing ghosts must not render as phantom typists on siblings.

A worker that crashes mid-typing never runs ``stop_typing``. Its members in
the shared ``typing:channel:<id>`` set linger while sibling workers keep
refreshing the key TTL with their own frames, so a plain read used to report
the dead worker's user as still typing. The persisted ``expires_at`` lease is
now enforced on read with a bounded prune.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.presence.manager.typing as typing_module
from src.core.presence.manager import PresenceManager

pytestmark = pytest.mark.unit


class FakeValkey:
    """Minimal in-process Valkey double for the two shared typing sets."""

    def __init__(self):
        self.sets = {}
        self.srem_calls = []

    def sadd(self, key, value):
        self.sets.setdefault(key, set()).add(value)
        return 1

    def smembers(self, key):
        return set(self.sets.get(key, set()))

    def srem(self, key, *values):
        bucket = self.sets.setdefault(key, set())
        removed = 0
        for value in values:
            if value in bucket:
                bucket.remove(value)
                removed += 1
        self.srem_calls.append((key, tuple(values)))
        return removed

    def expire(self, key, ttl):
        return 1


class FakeTypingDB:
    """Backing store whose ``expires_at`` is the per-member lease deadline."""

    def __init__(self):
        self.rows = {}
        self.cleanups = 0

    def upsert(self, table, columns, values, *args):
        row = dict(zip(columns, values))
        self.rows[row["user_id"]] = row
        return row

    def fetch_all(self, sql, params=()):
        if "user_id IN" in sql:
            channel_id = int(params[0])
            wanted = {int(v) for v in params[1:]}
            return [
                dict(r)
                for uid, r in self.rows.items()
                if uid in wanted and int(r["channel_id"]) == channel_id
            ]
        if "FROM pres_typing WHERE channel_id" in sql:
            channel_id = int(params[0])
            return [
                dict(r)
                for r in self.rows.values()
                if int(r["channel_id"]) == channel_id
            ]
        return []

    def execute(self, sql, params=()):
        if "DELETE FROM pres_typing WHERE expires_at" in sql:
            self.cleanups += 1
            cutoff = int(params[0])
            for uid in [
                u for u, r in self.rows.items() if int(r["expires_at"]) < cutoff
            ]:
                del self.rows[uid]
        return None


def _manager(monkeypatch, fake, now):
    monkeypatch.setattr(typing_module, "valkey_available", lambda: True)
    monkeypatch.setattr(typing_module, "get_valkey_client", lambda: fake)
    db = FakeTypingDB()
    pm = PresenceManager(db)
    monkeypatch.setattr(pm, "_validate_user", lambda uid: None)
    monkeypatch.setattr(pm, "_get_timestamp", lambda: now[0])
    return pm, db


def test_crashed_worker_typing_ghost_is_pruned_on_read(monkeypatch):
    fake = FakeValkey()
    now = [1000]
    pm, db = _manager(monkeypatch, fake, now)

    # Worker A's user 1 types, then the worker dies without stop_typing.
    # Worker B's user 2 types 5s later, refreshing the shared key TTL without
    # touching the dead worker's still-unexpired DB row.
    pm.start_typing(1, 10)
    now[0] = 6000
    pm.start_typing(2, 10)
    assert fake.smembers("typing:channel:10") == {"1", "2"}

    # 2s later user 1's lease (1000+6000) has expired while user 2's is still
    # live. A sibling reading the channel used to render both as typing.
    now[0] = 8000
    users = [t.user_id for t in pm.get_typing_users(10)]
    assert users == [2]
    assert fake.smembers("typing:channel:10") == {"2"}
    assert ("typing:channel:10", ("1",)) in fake.srem_calls
    assert ("typing:user:1", ("10",)) in fake.srem_calls


def test_orphan_inspection_is_bounded(monkeypatch):
    fake = FakeValkey()
    now = [1000]
    pm, db = _manager(monkeypatch, fake, now)

    cap = typing_module.MAX_TYPING_ORPHANS_PER_CHECK
    key = "typing:channel:77"
    fake.sets[key] = {str(i) for i in range(cap + 20)}
    # No backing DB rows: every inspected member has no proof of life.
    assert pm.get_typing_users(77) == []
    assert len(fake.srem_calls) == cap * 2  # channel set + user index per member
    assert len(fake.sets[key]) == 20

    before = len(fake.srem_calls)
    assert pm.get_typing_users(77) == []
    assert len(fake.srem_calls) - before == 40
    assert len(fake.sets[key]) == 0


def test_live_lease_survives_prune(monkeypatch):
    """A member whose lease is still valid is never SREM'd."""
    fake = FakeValkey()
    now = [1000]
    pm, db = _manager(monkeypatch, fake, now)

    pm.start_typing(3, 11)
    assert [t.user_id for t in pm.get_typing_users(11)] == [3]
    assert fake.srem_calls == []
    assert fake.smembers("typing:channel:11") == {"3"}
