"""Single-user cached friend/blocked id lists must not pass coerced types.

The bulk readers were fixed to require plain-int elements (see
``test_bulk_cached_id_type_coercion``), but the single-user readers
``get_friend_ids`` / ``get_blocked_user_ids`` / ``get_all_blocked_ids``
still hydrated the *same* peer-writable shared-cache keys
(``user_friends:int:*`` / ``user_blocked:*`` / ``user_blocked_all:int:*``)
through the generic ``@cached`` decorator, which returns the stored
value verbatim. A peer-written ``[True]`` / ``["042"]`` / ``[42.9]``
therefore reached downstream ``{int(fid) for fid in ...}`` membership
checks and granted friend/block verdicts for users 1/42.

The single readers now apply the same ``_strict_cached_id_list``
discipline as the bulk readers: anything but a list/tuple of plain
``int`` elements is a miss recomputed from the authoritative rows.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

from src.core.database.cache.base import mem_cache_delete, mem_cache_set
from src.core.database.cache.serialization import generate_cache_key
from src.core.relationships.manager.blocking import BlockingMixin
from src.core.relationships.manager.friends import FriendsMixin

pytestmark = [pytest.mark.unit, pytest.mark.relationships]

USER = 99
AUTH = 77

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

_BAD_VALUES = _BAD_LISTS + ["42", 42, 42.9, True, {"42": None}]


class _DB:
    """Fake DB answering the friend and blocked single lookups."""

    def __init__(self):
        self.queries = []

    def fetch_all(self, sql, params=None):
        self.queries.append((sql, tuple(params or ())))
        if "rel_friends" in sql:
            return [{"friend_id": AUTH}]
        if "blocked_id as user_id" in sql:
            return [{"user_id": AUTH}]
        return [{"blocked_id": AUTH}]


@pytest.fixture(autouse=True)
def _clean_keys():
    keys = [
        generate_cache_key("user_friends", USER),
        generate_cache_key("user_blocked", USER),
        generate_cache_key("user_blocked_all", USER),
    ]
    for key in keys:
        mem_cache_delete(key)
    yield
    for key in keys:
        mem_cache_delete(key)


def _friends_manager(db):
    mgr = object.__new__(FriendsMixin)
    mgr._db = db
    return mgr


def _blocking_manager(db):
    mgr = object.__new__(BlockingMixin)
    mgr._db = db
    return mgr


# --- get_friend_ids -----------------------------------------------------------


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_friend_ids_are_recomputed(bad):
    db = _DB()
    mgr = _friends_manager(db)
    mem_cache_set(generate_cache_key("user_friends", USER), bad, 300)
    assert mgr.get_friend_ids(USER) == [AUTH]
    assert len(db.queries) == 1


def test_plain_int_cached_friend_ids_still_hydrate_without_db():
    db = _DB()
    mgr = _friends_manager(db)
    mem_cache_set(generate_cache_key("user_friends", USER), [10, 20], 300)
    assert mgr.get_friend_ids(USER) == [10, 20]
    assert db.queries == []


def test_empty_cached_friend_ids_still_hydrate_without_db():
    db = _DB()
    mgr = _friends_manager(db)
    mem_cache_set(generate_cache_key("user_friends", USER), [], 300)
    assert mgr.get_friend_ids(USER) == []
    assert db.queries == []


def test_get_friend_ids_invalidate_drops_cached_entry():
    db = _DB()
    mgr = _friends_manager(db)
    mem_cache_set(generate_cache_key("user_friends", USER), [10, 20], 300)
    assert mgr.get_friend_ids(USER) == [10, 20]
    invalidate = getattr(mgr.get_friend_ids, "invalidate", None)
    assert callable(invalidate)
    invalidate(mgr, USER)
    assert mgr.get_friend_ids(USER) == [AUTH]
    assert len(db.queries) == 1


# --- get_all_blocked_ids ------------------------------------------------------


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_all_blocked_ids_are_recomputed(bad):
    db = _DB()
    mgr = _blocking_manager(db)
    mem_cache_set(generate_cache_key("user_blocked_all", USER), bad, 300)
    assert mgr.get_all_blocked_ids(USER) == [AUTH]
    assert len(db.queries) == 1


def test_plain_int_cached_all_blocked_ids_still_hydrate_without_db():
    db = _DB()
    mgr = _blocking_manager(db)
    mem_cache_set(generate_cache_key("user_blocked_all", USER), [10, 20], 300)
    assert mgr.get_all_blocked_ids(USER) == [10, 20]
    assert db.queries == []


def test_get_all_blocked_ids_invalidate_drops_cached_entry():
    db = _DB()
    mgr = _blocking_manager(db)
    mem_cache_set(generate_cache_key("user_blocked_all", USER), [10, 20], 300)
    assert mgr.get_all_blocked_ids(USER) == [10, 20]
    invalidate = getattr(mgr.get_all_blocked_ids, "invalidate", None)
    assert callable(invalidate)
    invalidate(mgr, USER)
    assert mgr.get_all_blocked_ids(USER) == [AUTH]
    assert len(db.queries) == 1


# --- get_blocked_user_ids -----------------------------------------------------


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_blocked_user_ids_are_recomputed(bad):
    db = _DB()
    mgr = _blocking_manager(db)
    mem_cache_set(generate_cache_key("user_blocked", USER), bad, 300)
    assert mgr.get_blocked_user_ids(USER) == [AUTH]
    assert len(db.queries) == 1


def test_plain_int_cached_blocked_user_ids_still_hydrate_without_db():
    db = _DB()
    mgr = _blocking_manager(db)
    mem_cache_set(generate_cache_key("user_blocked", USER), [10, 20], 300)
    assert mgr.get_blocked_user_ids(USER) == [10, 20]
    assert db.queries == []


def test_get_blocked_user_ids_invalidate_drops_cached_entry():
    db = _DB()
    mgr = _blocking_manager(db)
    mem_cache_set(generate_cache_key("user_blocked", USER), [10, 20], 300)
    assert mgr.get_blocked_user_ids(USER) == [10, 20]
    invalidate = getattr(mgr.get_blocked_user_ids, "invalidate", None)
    assert callable(invalidate)
    invalidate(mgr, USER)
    assert mgr.get_blocked_user_ids(USER) == [AUTH]
    assert len(db.queries) == 1
