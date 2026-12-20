"""Cross-worker online ghosts must not render on online query reads.

``presence:online_users`` is a shared SET whose whole-key TTL is refreshed by
any live member's heartbeat. A worker that crashes mid-session never runs its
OFFLINE transition, so its members survive while siblings keep refreshing the
TTL. The online friend/server-member queries now enforce each member's
per-member liveness lease against ``pres_presence.last_seen`` and SREM expired
ghosts on read, under a bounded inspection cap.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.presence.manager.queries as queries_module
from src.core.presence.manager.queries import OnlineQueryMixin

pytestmark = pytest.mark.unit


class FakeValkey:
    """Minimal in-process Valkey double for the shared online-users SET."""

    def __init__(self):
        self.sets = {}
        self.srem_calls = []

    def smembers(self, key):
        return set(self.sets.get(key, set()))

    def srem(self, key, *values):
        bucket = self.sets.setdefault(key, set())
        for value in values:
            bucket.discard(value)
        self.srem_calls.append((key, tuple(values)))
        return len(values)


class FakeDB:
    """Per-member lease source: status + last_seen ms keyed by user id."""

    def __init__(self, rows):
        self.rows = rows

    def fetch_all(self, sql, params=()):
        if "pres_presence" not in sql:
            return []
        # The lease predicate is ``last_seen >= cutoff`` plus, once the
        # plausibility ceiling exists, ``last_seen <= ceiling``.
        if "last_seen <= ?" in sql:
            cutoff, ceiling = int(params[-2]), int(params[-1])
            wanted = {int(value) for value in params[:-2]}
        else:
            cutoff, ceiling = int(params[-1]), None
            wanted = {int(value) for value in params[:-1]}
        result = []
        for uid in wanted:
            status, last_seen = self.rows.get(uid, (None, -1))
            if (
                status in ("online", "idle", "dnd")
                and last_seen >= cutoff
                and (ceiling is None or last_seen <= ceiling)
            ):
                result.append({"user_id": uid})
        return result


class _Harness(OnlineQueryMixin):
    def __init__(self, db, now, timeout=5000):
        self._db = db
        self._now = now
        self._presence_timeout_ms = timeout
        self._relationships = None
        self._servers = None

    def _get_timestamp(self):
        return self._now[0]


class _Relationships:
    def __init__(self, ids):
        self.ids = list(ids)

    def get_friend_ids(self, user_id):
        return list(self.ids)


class _Servers:
    def __init__(self, member_ids):
        self.member_ids = list(member_ids)

    def _is_member(self, server_id, user_id):
        return True

    def get_member_user_ids(self, server_id):
        return list(self.member_ids)


def _harness(monkeypatch, fake, now, rows, timeout=5000):
    monkeypatch.setattr(queries_module, "valkey_available", lambda: True)
    monkeypatch.setattr(queries_module, "get_valkey_client", lambda: fake)
    return _Harness(FakeDB(rows), now, timeout)


def test_crashed_worker_online_ghost_is_pruned_on_read(monkeypatch):
    fake = FakeValkey()
    set_key = "presence:online_users"
    fake.sets[set_key] = {"1", "2"}
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {1: ("online", 1000), 2: ("online", 19_000)},
    )
    pm._relationships = _Relationships([1, 2])

    assert pm.get_online_friends(99) == [2]
    assert fake.sets[set_key] == {"2"}
    assert (set_key, ("1",)) in fake.srem_calls


def test_server_member_query_prunes_ghost(monkeypatch):
    fake = FakeValkey()
    set_key = "presence:online_users"
    fake.sets[set_key] = {"7", "8"}
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {7: ("idle", 19_500), 8: ("online", 500)},
    )
    pm._servers = _Servers([7, 8])

    assert pm.get_online_server_members(99, 5) == [7]
    assert fake.sets[set_key] == {"7"}


def test_orphan_inspection_is_bounded(monkeypatch):
    fake = FakeValkey()
    set_key = "presence:online_users"
    cap = queries_module.MAX_ONLINE_QUERY_ORPHANS_PER_CHECK
    fake.sets[set_key] = {str(i) for i in range(cap + 20)}
    now = [20_000]
    pm = _harness(monkeypatch, fake, now, {})
    pm._relationships = _Relationships(range(cap + 20))

    # Only the bounded prefix is inspected/pruned; the 20 uninspected members
    # are kept untouched, so one read cannot be forced into a full-set scan.
    assert len(pm.get_online_friends(99)) == 20
    assert len(fake.srem_calls) == 1
    assert len(fake.srem_calls[0][1]) == cap
    assert len(fake.sets[set_key]) == 20


def test_live_lease_survives_prune(monkeypatch):
    fake = FakeValkey()
    set_key = "presence:online_users"
    fake.sets[set_key] = {"3", "4"}
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {3: ("online", 19_000), 4: ("dnd", 18_000)},
    )
    pm._relationships = _Relationships([3, 4])

    assert pm.get_online_friends(99) == [3, 4]
    assert fake.srem_calls == []
    assert fake.sets[set_key] == {"3", "4"}


def test_far_future_lease_is_not_proof_of_life(monkeypatch):
    """A peer stamp beyond the bounded skew horizon must not pin a ghost.

    ``last_seen`` is written by whichever worker heartbeats the user. A
    corrupt far-future value keeps ``last_seen >= cutoff`` true forever, so
    the online-set member would survive every read-side prune.
    """
    fake = FakeValkey()
    set_key = "presence:online_users"
    fake.sets[set_key] = {"1", "2"}
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {1: ("online", now[0] + 10**12), 2: ("online", 19_000)},
    )
    pm._relationships = _Relationships([1, 2])

    assert pm.get_online_friends(99) == [2]
    assert fake.sets[set_key] == {"2"}
    assert (set_key, ("1",)) in fake.srem_calls
