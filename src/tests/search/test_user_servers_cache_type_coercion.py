"""Cached user-server/friend id lists must not coerce peer-written types.

``AccessControlMixin._get_user_server_ids``, ``_get_user_servers_map`` and
``_get_user_friends_map`` read id lists back from the peer-writable shared
cache (``user:servers:*`` / ``user_friends:*``). The sole legitimate writers
store a list of plain ints built from authoritative rows.

The readers hydrated with ``{int(x) for x in cached}``, laundering coerced
elements into a membership verdict: ``True`` became server 1, ``42.9``
became 42, ``"042"`` became 42 (a server the cache key never named as a
plain-int entry), and ``"false"`` raised ``ValueError`` on every read.

Hydration now requires every element to be exactly ``int`` (``type(x) is
int``, which also rejects ``bool``) and treats anything else as a miss that
recomputes from the authoritative rows.

Scalar/attribute assertions only; no sleeps.
"""

from unittest.mock import patch

import pytest

from src.core.search.manager.access import (
    AccessControlMixin,
    _strict_cached_id_set,
    _user_friends_cache_key,
)

pytestmark = [pytest.mark.unit, pytest.mark.search]

USER = 99

_BAD_LISTS = [
    [True],
    [False],
    [42.9],
    ["42"],
    ["042"],
    ["false"],
    [None],
    [[42]],
    [{"id": 42}],
    [42, True],
    [42, "43"],
]


class _DB:
    """Fake DB answering both server-membership and friend lookups."""

    def __init__(self, members=None, friends=None):
        self.members = members or {}
        self.friends = friends or {}
        self.queries = []

    def fetch_all(self, sql, params=None):
        self.queries.append((sql, tuple(params or ())))
        params = tuple(params or ())
        rows = []
        if "srv_members" in sql:
            for uid in params:
                for sid in self.members.get(uid, ()):
                    rows.append({"user_id": uid, "server_id": sid, "friend_id": sid})
        elif "rel_friends" in sql:
            for uid in params:
                for fid in self.friends.get(uid, ()):
                    rows.append({"user_id": uid, "friend_id": fid, "server_id": fid})
        return rows


class _Manager(AccessControlMixin):
    def __init__(self, db):
        self._db = db


def _manager(**kwargs):
    mgr = _Manager(_DB(**kwargs))
    return mgr, mgr._db


# --- helper: plain-int lists hydrate, everything else is a miss -------------


def test_strict_cached_id_set_accepts_plain_int_lists():
    assert _strict_cached_id_set([10, 20]) == {10, 20}
    assert _strict_cached_id_set([]) == set()


@pytest.mark.parametrize("bad", _BAD_LISTS)
def test_strict_cached_id_set_rejects_coerced_elements(bad):
    assert _strict_cached_id_set(bad) is None


@pytest.mark.parametrize("bad", ["not-a-list", 42, 42.9, True, {"42": None}])
def test_strict_cached_id_set_rejects_non_lists(bad):
    assert _strict_cached_id_set(bad) is None


# --- _get_user_server_ids ----------------------------------------------------


@pytest.mark.parametrize("bad", _BAD_LISTS)
def test_coerced_cached_server_ids_are_recomputed(bad):
    """``int(True)``/``int(42.9)``/``int("042")`` must not grant server
    1/42; the authoritative rows (server 77 only) decide instead."""
    mgr, db = _manager(members={USER: [77]})
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch("src.core.database.cache_get", return_value=list(bad)),
        patch("src.core.database.cache_set"),
    ):
        assert mgr._get_user_server_ids(USER) == {77}
    assert len(db.queries) == 1


def test_plain_int_cached_server_ids_still_hydrate_without_db():
    mgr, db = _manager(members={USER: [77]})
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch("src.core.database.cache_get", return_value=[10, 20]),
        patch("src.core.database.cache_set"),
    ):
        assert mgr._get_user_server_ids(USER) == {10, 20}
    assert db.queries == []


def test_empty_cached_server_ids_still_hydrate_without_db():
    mgr, db = _manager(members={USER: [77]})
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch("src.core.database.cache_get", return_value=[]),
        patch("src.core.database.cache_set"),
    ):
        assert mgr._get_user_server_ids(USER) == set()
    assert db.queries == []


# --- _get_user_servers_map (bulk MGET) ---------------------------------------


@pytest.mark.parametrize("bad", _BAD_LISTS)
def test_coerced_cached_bulk_server_ids_are_recomputed(bad):
    members = {1: [10], 2: [20]}
    cache = {"user:servers:1": list(bad), "user:servers:2": [20]}
    mgr, db = _manager(members=members)
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch(
            "src.core.database.cache_get_many",
            side_effect=lambda keys: {k: cache[k] for k in keys if k in cache},
        ),
        patch("src.core.database.cache_set"),
    ):
        result = mgr._get_user_servers_map([1, 2])
    assert result == {1: {10}, 2: {20}}
    assert len(db.queries) == 1
    assert sorted(db.queries[0][1]) == [1]


def test_plain_int_cached_bulk_server_ids_still_hydrate_without_db():
    cache = {"user:servers:1": [11], "user:servers:2": [12]}
    mgr, db = _manager(members={1: [10], 2: [20]})
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch(
            "src.core.database.cache_get_many",
            side_effect=lambda keys: {k: cache[k] for k in keys if k in cache},
        ),
        patch("src.core.database.cache_set"),
    ):
        assert mgr._get_user_servers_map([1, 2]) == {1: {11}, 2: {12}}
    assert db.queries == []


# --- _get_user_friends_map (bulk MGET) ---------------------------------------


@pytest.mark.parametrize("bad", _BAD_LISTS)
def test_coerced_cached_friend_ids_are_recomputed(bad):
    cache = {_user_friends_cache_key(1): list(bad)}
    mgr, db = _manager(friends={1: [55]})
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch(
            "src.core.database.cache_get_many",
            side_effect=lambda keys: {k: cache[k] for k in keys if k in cache},
        ),
        patch("src.core.database.cache_set"),
    ):
        result = mgr._get_user_friends_map([1])
    assert result == {1: {55}}
    assert len(db.queries) == 1


def test_plain_int_cached_friend_ids_still_hydrate_without_db():
    cache = {_user_friends_cache_key(1): [66]}
    mgr, db = _manager(friends={1: [55]})
    with (
        patch("src.core.database.valkey_available", return_value=True),
        patch(
            "src.core.database.cache_get_many",
            side_effect=lambda keys: {k: cache[k] for k in keys if k in cache},
        ),
        patch("src.core.database.cache_set"),
    ):
        assert mgr._get_user_friends_map([1]) == {1: {66}}
    assert db.queries == []
