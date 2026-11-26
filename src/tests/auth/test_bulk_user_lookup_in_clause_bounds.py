"""Bulk user-lookup ``IN (...)`` fan-out is bounded to a fixed chunk size.

Both ``ProfileMixin`` bulk resolvers used to build one ``WHERE id IN (...)``
statement from the entire caller list.  A cold listing can fan out well past
one page -- e.g. the read-receipt reader ids of a busy channel -- so that one
statement could carry thousands of bind variables.  Both resolvers now chunk
the SQL into bounded statements; the union of the results is unchanged.
"""

from __future__ import annotations

import pytest

import src.core.database as db_pkg
from src.core.auth.managers.profile import (
    _PROFILE_BULK_SQL_CHUNK,
    ProfileMixin,
)
from src.core.database import invalidate_pattern

pytestmark = [pytest.mark.unit]

N = _PROFILE_BULK_SQL_CHUNK * 2 + 7  # deliberately spans three chunks


def _row(uid: int) -> dict:
    """A row that satisfies both bulk resolvers' result construction."""
    return {
        "id": uid,
        "username": f"user_{uid}",
        "created_at": 1000 + uid,
        "updated_at": 1000 + uid,
        "permissions": "{}",
        "account_type": "user",
        "badges": None,
    }


class _CountingDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append((sql, tuple(params)))
        return [_row(uid) for uid in params]


@pytest.fixture(autouse=True)
def _clear_profile_cache():
    invalidate_pattern("user_profile:*")
    yield
    invalidate_pattern("user_profile:*")


def test_user_profiles_bulk_sql_in_is_bounded(monkeypatch):
    """Cold profile hydration chunks the SQL fallback instead of one giant IN."""
    db = _CountingDB()
    mixin = ProfileMixin()
    mixin._db = db
    ids = list(range(1, N + 1))

    # Cold shared cache: every id falls through to the SQL path.
    monkeypatch.setattr(db_pkg, "valkey_available", lambda: False)

    result = mixin.get_user_profiles_bulk(ids)

    assert set(result) == {str(uid) for uid in ids}
    assert len(db.calls) == 3
    assert all(0 < len(params) <= _PROFILE_BULK_SQL_CHUNK for _, params in db.calls)
    assert [uid for _, params in db.calls for uid in params] == ids


def test_users_bulk_sql_in_is_bounded():
    """The legacy bulk user resolver chunks its IN clause the same way."""
    db = _CountingDB()
    mixin = ProfileMixin()
    mixin._db = db
    # Keep the assertion on the SQL boundary; model construction is irrelevant.
    mixin._dict_to_user = lambda row: row["id"]
    ids = list(range(1, N + 1))

    result = mixin.get_users_bulk(ids)

    assert set(result) == set(ids)
    assert len(db.calls) == 3
    assert all(0 < len(params) <= _PROFILE_BULK_SQL_CHUNK for _, params in db.calls)
    assert [uid for _, params in db.calls for uid in params] == ids
