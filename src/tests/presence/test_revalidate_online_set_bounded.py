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
        self.order = [str(m) for m in members]
        self.sets = {SET_KEY: set(self.order)}
        self.srem_calls = []
        self.scan_calls = []
        self.smembers_calls = 0

    def sscan(self, key, cursor=0, count=None, match=None):
        self.scan_calls.append((key, cursor, count))
        live = [m for m in self.order if m in self.sets.get(key, set())]
        start = int(cursor)
        batch = live[start : start + (count or 10)]
        nxt = start + len(batch)
        if nxt >= len(live):
            nxt = 0
        return str(nxt), batch

    def smembers(self, key):
        self.smembers_calls += 1
        return set(self.sets.get(key, set()))

    def srem(self, key, *values):
        bucket = self.sets.setdefault(key, set())
        for value in values:
            bucket.discard(value)
        self.srem_calls.append((key, tuple(values)))
        return len(values)


class LegacySetValkey:
    """Client with no SSCAN surface: the online SET must not be read whole."""

    def __init__(self, members):
        self.members = set(str(m) for m in members)
        self.srem_calls = []
        self.smembers_calls = 0

    def smembers(self, key):
        self.smembers_calls += 1
        return set(self.members)

    def srem(self, key, *values):
        for value in values:
            self.members.discard(value)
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
    status_module.StatusMixin._online_set_scan_cursor = b"0"
    yield
    status_module.StatusMixin._online_set_revalidated_at = 0
    status_module.StatusMixin._online_set_scan_cursor = b"0"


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


def test_revalidation_walks_pages_instead_of_materialising_the_set(monkeypatch):
    total = status_module._ONLINE_REVALIDATION_SCAN_PAGE * 8
    fake = FakeValkey(str(i) for i in range(total))
    pm = _harness(monkeypatch, fake, [120_000], {})

    pm._revalidate_online_users_set()

    # Only a bounded number of SSCAN pages were requested: the deployment-wide
    # SET was never materialised with SMEMBERS.
    assert fake.smembers_calls == 0
    assert len(fake.scan_calls) <= status_module._ONLINE_REVALIDATION_SCAN_PAGES
    assert all(
        count == status_module._ONLINE_REVALIDATION_SCAN_PAGE
        for _key, _cursor, count in fake.scan_calls
    )
    pruned = sum(len(values) for _key, values in fake.srem_calls)
    assert pruned <= status_module.MAX_ONLINE_REVALIDATION_MEMBERS
    assert len(fake.sets[SET_KEY]) == total - pruned


def test_scan_cursor_resumes_across_revalidation_passes(monkeypatch):
    total = status_module._ONLINE_REVALIDATION_SCAN_PAGE * 8
    fake = FakeValkey(str(i) for i in range(total))
    pm = _harness(monkeypatch, fake, [120_000], {})

    pm._revalidate_online_users_set()
    resume = status_module.StatusMixin._online_set_scan_cursor
    assert resume != b"0"

    status_module.StatusMixin._online_set_revalidated_at = 0
    fake.scan_calls.clear()
    pm._revalidate_online_users_set()

    # The next pass continues the walk instead of restarting from zero.
    assert fake.scan_calls[0][1] == resume
    assert fake.smembers_calls == 0


def test_completed_walk_restarts_at_zero(monkeypatch):
    fake = FakeValkey({"1", "2"})
    pm = _harness(
        monkeypatch,
        fake,
        [120_000],
        {1: ("online", 119_000), 2: ("online", 119_000)},
    )

    pm._revalidate_online_users_set()

    assert status_module.StatusMixin._online_set_scan_cursor == b"0"


def test_client_without_sscan_is_never_read_with_smembers(monkeypatch):
    fake = LegacySetValkey({"1", "2", "3"})
    pm = _harness(monkeypatch, fake, [120_000], {})

    pm._revalidate_online_users_set()

    # No fallback to the whole-set read: without a scan nothing is pruned.
    assert fake.smembers_calls == 0
    assert fake.srem_calls == []
    assert fake.members == {"1", "2", "3"}


def test_far_future_lease_is_not_proof_of_life(monkeypatch):
    """A peer stamp beyond the bounded skew horizon is pruned, not trusted.

    The whole-set TTL is refreshed by any live member, so a far-future
    ``last_seen`` (corrupt peer clock/write) would otherwise keep a ghost in
    the shared online index forever: the cutoff comparison stays true until
    the clock catches up.
    """
    fake = FakeValkey({"1", "2"})
    now = 120_000
    pm = _harness(
        monkeypatch,
        fake,
        [now],
        {1: ("online", now + 10**12), 2: ("online", now - 1_000)},
    )

    pm._revalidate_online_users_set()

    assert fake.srem_calls == [(SET_KEY, ("1",))]
    assert fake.sets[SET_KEY] == {"2"}
