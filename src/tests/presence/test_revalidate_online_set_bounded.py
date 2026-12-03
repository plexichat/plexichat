"""Bounded cross-worker online-set revalidation.

``presence:online_users`` is a Valkey SET shared by every worker. The periodic
revalidation pass used to read every member and emit one SREM carrying every
stale id -- a single broker command that grew with the whole deployment and an
O(all users) worker scan. This module caps the inspection and chunks the prune.
Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.presence.manager.status as status_module
from src.core.presence.manager.status import StatusMixin

pytestmark = pytest.mark.unit

SET_KEY = "presence:online_users"


class FakeValkey:
    """In-process double for the shared online-users SET."""

    def __init__(self, members):
        self.sets = {SET_KEY: set(str(m) for m in members)}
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
    """Per-member liveness lease source (no real database)."""

    def __init__(self, rows):
        self.rows = rows
        self.fetch_all_calls = 0

    def fetch_all(self, sql, params=()):
        if "pres_presence" not in sql:
            return []
        self.fetch_all_calls += 1
        cutoff = int(params[-1])
        wanted = {int(value) for value in params[:-1]}
        result = []
        for uid in wanted:
            status, last_seen = self.rows.get(uid, (None, -1))
            if status in ("online", "idle", "dnd") and last_seen >= cutoff:
                result.append({"user_id": uid})
        return result


class _Harness(StatusMixin):
    def __init__(self, db, now, timeout=5000):
        self._db = db
        self._now = now
        self._presence_timeout_ms = timeout

    def _get_timestamp(self):
        return self._now[0]


@pytest.fixture(autouse=True)
def _reset_throttle():
    status_module.StatusMixin._online_set_revalidated_at = 0
    yield
    status_module.StatusMixin._online_set_revalidated_at = 0


def _harness(monkeypatch, fake, now, rows, timeout=5000):
    monkeypatch.setattr(status_module, "valkey_available", lambda: True)
    monkeypatch.setattr(status_module, "get_valkey_client", lambda: fake)
    return _Harness(FakeDB(rows), now, timeout)


def test_revalidation_inspection_is_bounded(monkeypatch):
    cap = status_module.MAX_ONLINE_REVALIDATION_MEMBERS
    fake = FakeValkey(str(i) for i in range(cap + 20))
    pm = _harness(monkeypatch, fake, [120_000], {})

    pm._revalidate_online_users_set()

    # Only the bounded prefix was inspected (one DB query, not one per all
    # members); the 20 uninspected members are left for a later pass.
    assert pm._db.fetch_all_calls == 1
    assert len(fake.sets[SET_KEY]) == 20


def test_revalidation_srem_is_chunked(monkeypatch):
    cap = status_module.MAX_ONLINE_REVALIDATION_MEMBERS
    chunk = status_module._ONLINE_REVALIDATION_SREM_CHUNK
    fake = FakeValkey(str(i) for i in range(cap))  # every member is stale
    pm = _harness(monkeypatch, fake, [120_000], {})

    pm._revalidate_online_users_set()

    assert fake.srem_calls
    assert len(fake.srem_calls) == (cap + chunk - 1) // chunk
    assert all(len(values) <= chunk for _key, values in fake.srem_calls)
    assert sum(len(values) for _key, values in fake.srem_calls) == cap
    assert fake.sets[SET_KEY] == set()


def test_live_members_survive_revalidation(monkeypatch):
    fake = FakeValkey({"1", "2"})
    pm = _harness(monkeypatch, fake, [120_000], {1: ("online", 119_000)})

    pm._revalidate_online_users_set()

    assert fake.srem_calls == [(SET_KEY, ("2",))]
    assert fake.sets[SET_KEY] == {"1"}
