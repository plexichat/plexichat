"""Expired typing leases past the bounded prune cap must not render as typists.

``get_typing_users`` only SREM-prunes ``MAX_TYPING_ORPHANS_PER_CHECK`` members
per read, so on a busy channel the tail of ``typing:channel:<id>`` is not
pruned. The per-member lease (``pres_typing.expires_at``) is fetched for every
member regardless of the cap, so an expired lease in that tail -- a crashed
worker's ghost that sibling frames keep alive via the whole-key TTL -- must
still be excluded from the response instead of being served as a live typist.

Assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.presence.manager.typing as typing_module
from src.core.presence.manager import PresenceManager

pytestmark = pytest.mark.unit

CHANNEL = 88
NOW = 100_000


class FakeValkey:
    """In-process double for the shared typing sets, preserving id order."""

    def __init__(self, members):
        self.order = [str(m) for m in members]
        self.sets = {f"typing:channel:{CHANNEL}": set(self.order)}
        self.srem_calls = []

    def smembers(self, key):
        # A list keeps the prune prefix deterministic in the test; the real
        # client returns an unordered set and the bound is order-agnostic.
        return [m for m in self.order if m in self.sets.get(key, set())]

    def srem(self, key, *values):
        bucket = self.sets.setdefault(key, set())
        for value in values:
            bucket.discard(value)
        self.srem_calls.append((key, tuple(values)))
        return len(values)

    def expire(self, key, ttl):
        return 1


class FakeDB:
    """Backing ``pres_typing`` rows keyed by user id."""

    def __init__(self, rows):
        self.rows = rows
        self.cleanups = 0

    def fetch_all(self, sql, params=()):
        if "user_id IN" in sql:
            channel_id = int(params[0])
            wanted = {int(v) for v in params[1:]}
            return [
                dict(row)
                for uid, row in self.rows.items()
                if uid in wanted and int(row["channel_id"]) == channel_id
            ]
        if "FROM pres_typing WHERE channel_id" in sql:
            return [
                dict(row)
                for row in self.rows.values()
                if int(row["channel_id"]) == CHANNEL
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


def _row(uid: int, expires_at: int) -> dict:
    return {
        "id": uid,
        "user_id": uid,
        "channel_id": CHANNEL,
        "started_at": NOW - 1000,
        "expires_at": expires_at,
    }


def _manager(monkeypatch, fake, db):
    monkeypatch.setattr(typing_module, "valkey_available", lambda: True)
    monkeypatch.setattr(typing_module, "get_valkey_client", lambda: fake)
    pm = PresenceManager(db)
    monkeypatch.setattr(pm, "_validate_user", lambda uid: None)
    monkeypatch.setattr(pm, "_get_timestamp", lambda: NOW)
    return pm


def test_expired_tail_lease_is_not_served(monkeypatch):
    cap = typing_module.MAX_TYPING_ORPHANS_PER_CHECK
    members = list(range(1, cap + 21))  # cap live + 20 beyond the prune cap
    fake = FakeValkey(members)
    rows = {uid: _row(uid, NOW + 5_000) for uid in members[:cap]}
    rows.update({uid: _row(uid, NOW - 1) for uid in members[cap:]})
    db = FakeDB(rows)
    pm = _manager(monkeypatch, fake, db)

    served = [t.user_id for t in pm.get_typing_users(CHANNEL)]

    # Only the members whose lease is live are served. The expired tail is
    # beyond the prune cap, so it is not SREM'd this pass, but it must not be
    # rendered as typing either.
    assert served == members[:cap]
    assert fake.srem_calls == []
    assert all(
        str(uid) in fake.sets[f"typing:channel:{CHANNEL}"] for uid in members[cap:]
    ), fake.srem_calls


def test_live_tail_lease_is_still_served(monkeypatch):
    cap = typing_module.MAX_TYPING_ORPHANS_PER_CHECK
    members = list(range(1, cap + 6))
    fake = FakeValkey(members)
    rows = {uid: _row(uid, NOW + 5_000) for uid in members}
    pm = _manager(monkeypatch, fake, FakeDB(rows))

    served = [t.user_id for t in pm.get_typing_users(CHANNEL)]

    # Beyond-cap members are not dropped just because the prune skipped them:
    # a live lease is still proof of life.
    assert served == members
