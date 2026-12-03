"""SCALE-134: bulk TTL'd shared-cache writes are one round trip, fail closed.

``get_user_profiles_bulk`` used to write each cold profile back with its own
``cache_set`` -- one SET-with-EXPIRE round trip per user. ``cache_set_many``
now batches the fan-out into a bounded number of Lua EVALs (atomic, the MULTI
equivalent). These tests use in-process fakes only: no real Valkey, no sleeps.
"""

import pytest

from src.core.database.cache import operations
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = [pytest.mark.unit]


class _ScriptFake:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def eval_lua(self, script, keys=None, args=None):
        self.calls.append((script, list(keys or []), list(args or [])))
        if self.fail:
            raise ValkeyOperationError("broker rejected EVAL")
        return len(keys or [])


@pytest.fixture
def fake(monkeypatch):
    client = _ScriptFake()
    monkeypatch.setattr(operations, "get_client", lambda: client)
    monkeypatch.setattr(operations, "is_available", lambda: True)
    return client


def test_set_many_is_one_round_trip_with_ttl(fake):
    items = [(f"user_profile:{i}", {"id": i, "badges": []}) for i in range(40)]
    assert operations.cache_set_many(items, ttl=300) is True
    assert len(fake.calls) == 1
    script, keys, args = fake.calls[0]
    assert keys == [key for key, _ in items]
    assert len(args) == 2 * len(items)
    assert all(int(args[2 * i + 1]) == 300 for i in range(len(items)))
    assert "redis.call" in script and "EX" in script


def test_set_many_fail_closed_on_broker_error(fake):
    fake.fail = True
    assert operations.cache_set_many([(f"k:{i}", i) for i in range(5)], ttl=30) is False
    # The whole batch fails as one unit: no per-key retry, no partial success.
    assert len(fake.calls) == 1


def test_set_many_empty_is_a_noop(fake):
    assert operations.cache_set_many([], ttl=5) is True
    assert fake.calls == []


def test_set_many_bounds_fanout(fake):
    items = [(f"k:{i}", i) for i in range(1200)]
    assert operations.cache_set_many(items, ttl=7) is True
    assert [len(call[1]) for call in fake.calls] == [500, 500, 200]


def test_bulk_profile_writeback_is_batched(monkeypatch):
    import src.core.database as db_pkg
    from src.core.auth.managers.profile import (
        ProfileMixin,
        reset_profile_bulk_l1_stats,
    )
    from src.core.database import invalidate_pattern

    invalidate_pattern("user_profile:*")
    reset_profile_bulk_l1_stats()

    class _DB:
        def fetch_all(self, sql, params=()):
            return [
                {
                    "id": uid,
                    "username": f"u{uid}",
                    "created_at": 1,
                    "permissions": "{}",
                    "account_type": "user",
                    "badges": None,
                }
                for uid in params
            ]

    mixin = ProfileMixin()
    mixin._db = _DB()
    writes = []

    def _set_many(items, ttl=None):
        writes.append((list(items), ttl))
        return True

    monkeypatch.setattr(db_pkg, "valkey_available", lambda: True)
    monkeypatch.setattr(db_pkg, "cache_get_many", lambda keys: {})
    monkeypatch.setattr(operations, "cache_set_many", _set_many)

    ids = list(range(9001, 9061))
    result = mixin.get_user_profiles_bulk(ids)

    assert set(result) == {str(uid) for uid in ids}
    assert len(writes) == 1
    keys, ttl = writes[0]
    assert len(keys) == 60
    assert ttl == 300
    invalidate_pattern("user_profile:*")
    reset_profile_bulk_l1_stats()
