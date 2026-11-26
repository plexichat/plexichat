"""Regression: bulk online-id IN clauses are bounded to a fixed chunk size.

``get_online_server_members`` is reached on every @here mention (via the
notification fan-out's system caller) and ``get_online_friends`` backs the
friend roster read. Both build a ``user_id IN (...)`` from a list that grows
with server membership / accepted friend requests. Before this fix a single
statement bound one variable per id, so a roster past the backend bind cap
raised "too many SQL variables" and failed the whole request. The resolvers
must split the ids into bounded chunks and return exactly the same rows.
"""

import pytest

from src.core.presence.manager.queries import (
    _ONLINE_ID_CHUNK_SIZE,
    OnlineQueryMixin,
)

pytestmark = pytest.mark.unit

N = _ONLINE_ID_CHUNK_SIZE * 2 + 7  # deliberately spans three chunks
_STATUS_BINDS = 3  # online / idle / dnd status filter


class _CountingDB:
    """Records every bound parameter tuple and returns rows for online ids."""

    def __init__(self, online):
        self.online = set(online)
        self.calls = []

    def fetch_all(self, sql, params=()):
        params = tuple(params)
        self.calls.append((sql, params))
        return [{"user_id": uid} for uid in params if uid in self.online]


class _Servers:
    def __init__(self, ids):
        self.ids = ids

    def get_member_user_ids(self, server_id):
        return list(self.ids)


class _Relationships:
    def __init__(self, ids):
        self.ids = ids

    def get_friend_ids(self, user_id):
        return list(self.ids)


def _mixin(db, relationships=None, servers=None):
    obj = object.__new__(OnlineQueryMixin)
    obj._db = db
    obj._relationships = relationships
    obj._servers = servers
    return obj


@pytest.fixture(autouse=True)
def _force_db_fallback(monkeypatch):
    """Take the SQL fallback path; the Valkey path binds no ids at all."""
    monkeypatch.setattr(
        "src.core.presence.manager.queries.valkey_available", lambda: False
    )


def test_online_server_members_in_is_bounded():
    ids = list(range(1, N + 1))
    online = ids[::3]
    db = _CountingDB(online)
    mgr = _mixin(db, servers=_Servers(ids))

    result = mgr.get_online_server_members(0, 4242)

    assert set(result) == set(online)
    assert len(db.calls) == 3
    assert all(
        0 < len(params) <= _ONLINE_ID_CHUNK_SIZE + _STATUS_BINDS
        for _, params in db.calls
    )
    assert [uid for _, params in db.calls for uid in params[:-_STATUS_BINDS]] == ids


def test_online_friends_in_is_bounded():
    ids = list(range(1, N + 1))
    online = ids[1::3]
    db = _CountingDB(online)
    mgr = _mixin(db, relationships=_Relationships(ids))

    result = mgr.get_online_friends(7)

    assert set(result) == set(online)
    assert len(db.calls) == 3
    assert all(
        0 < len(params) <= _ONLINE_ID_CHUNK_SIZE + _STATUS_BINDS
        for _, params in db.calls
    )
    assert [uid for _, params in db.calls for uid in params[:-_STATUS_BINDS]] == ids
