"""Online queries must probe candidates, never SMEMBERS the whole set.

``get_online_friends`` / ``get_online_server_members`` used to fetch the
entire cross-worker ``presence:online_users`` SET (every online user in
the deployment) on every read — including the @here fan-out on every
message send — just to intersect it with a few friend/member ids. The
fix probes membership for the caller's candidates only (chunked
SMISMEMBER), then lease-checks a bounded prefix of the present ones.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.presence.manager.queries as queries_module
from src.core.presence.manager.queries import OnlineQueryMixin

pytestmark = pytest.mark.unit

SET_KEY = "presence:online_users"


class FakeValkey:
    """In-process double exposing SMISMEMBER/SREM (no usable SMEMBERS)."""

    def __init__(self, members=()):
        self.sets = {SET_KEY: {str(m) for m in members}}
        self.srem_calls = []
        self.smismember_calls = []
        self.smembers_calls = 0

    def smembers(self, key):
        self.smembers_calls += 1
        return set(self.sets.get(key, set()))

    def smismember(self, key, members):
        members = list(members)
        self.smismember_calls.append((key, tuple(members)))
        bucket = self.sets.get(key, set())
        return [str(m) in bucket for m in members]

    def srem(self, key, *values):
        bucket = self.sets.setdefault(key, set())
        for value in values:
            bucket.discard(value)
        self.srem_calls.append((key, tuple(values)))
        return len(values)


class LegacyValkey:
    """Double with only SMEMBERS/SREM (pre-SMISMEMBER clients)."""

    def __init__(self, members=()):
        self.sets = {SET_KEY: {str(m) for m in members}}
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


def test_online_friends_probes_candidates_without_smembers(monkeypatch):
    # A large unrelated online population must not be fetched or scanned.
    fake = FakeValkey([1, 2, *range(10_000, 15_000)])
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {1: ("online", 1000), 2: ("online", 19_000)},
    )
    pm._relationships = _Relationships([1, 2, 3])

    assert pm.get_online_friends(99) == [2]
    assert fake.smembers_calls == 0
    probed = [m for _key, members in fake.smismember_calls for m in members]
    assert probed == ["1", "2", "3"]
    # The stale ghost among the candidates is still pruned on read.
    assert fake.sets[SET_KEY] == {"2", *{str(i) for i in range(10_000, 15_000)}}
    assert (SET_KEY, ("1",)) in fake.srem_calls


def test_online_server_members_probes_candidates_without_smembers(monkeypatch):
    fake = FakeValkey([7, 8, *range(20_000, 25_000)])
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {7: ("idle", 19_500), 8: ("online", 500)},
    )
    pm._servers = _Servers([7, 8, 9])

    assert pm.get_online_server_members(99, 5) == [7]
    assert fake.smembers_calls == 0
    probed = [m for _key, members in fake.smismember_calls for m in members]
    assert probed == ["7", "8", "9"]
    assert "8" not in fake.sets[SET_KEY]


def test_smismember_probes_are_chunked(monkeypatch):
    chunk = queries_module._ONLINE_LEASE_CHUNK
    ids = list(range(1, chunk * 2 + 3))
    fake = FakeValkey(ids)
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {uid: ("online", 19_000) for uid in ids},
    )
    pm._relationships = _Relationships(ids)

    assert pm.get_online_friends(99) == ids
    assert fake.smembers_calls == 0
    assert len(fake.smismember_calls) == 3
    assert all(len(members) <= chunk for _k, members in fake.smismember_calls)


def test_lease_inspection_stays_bounded(monkeypatch):
    cap = queries_module.MAX_ONLINE_QUERY_ORPHANS_PER_CHECK
    ids = list(range(cap + 20))
    fake = FakeValkey(ids)
    now = [20_000]
    pm = _harness(monkeypatch, fake, now, {})
    pm._relationships = _Relationships(ids)

    # Only the bounded prefix is lease-checked/pruned; the uninspected
    # tail is kept untouched, exactly as before the candidate scoping.
    assert len(pm.get_online_friends(99)) == 20
    assert len(fake.srem_calls) == 1
    assert len(fake.srem_calls[0][1]) == cap


def test_legacy_smembers_only_client_still_works(monkeypatch):
    fake = LegacyValkey([1, 2])
    now = [20_000]
    pm = _harness(
        monkeypatch,
        fake,
        now,
        {1: ("online", 1000), 2: ("online", 19_000)},
    )
    pm._relationships = _Relationships([1, 2])

    assert pm.get_online_friends(99) == [2]
    assert fake.sets[SET_KEY] == {"2"}
