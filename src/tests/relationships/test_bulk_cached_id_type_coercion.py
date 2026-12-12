"""Bulk cached friend/blocked id lists must not coerce peer-written types.

``FriendsMixin.get_friend_ids_bulk`` and
``BlockingMixin.get_all_blocked_ids_bulk`` read id lists back from the
peer-writable shared cache (``user_friends:int:*`` /
``user_blocked_all:int:*``). The sole legitimate writers store lists of
plain ints built from authoritative rows.

The readers hydrated with ``[int(item) for item in value]``, laundering
coerced elements into a friendship/block verdict used for DM/presence
audiences: ``True`` became user 1, ``42.9`` became 42 and ``"042"``
became 42. The blocked reader additionally iterated a bare string value
character-by-character, so ``"42"`` became ``[4, 2]``.

Hydration now requires every element to be exactly ``int`` (``type(x) is
int``, which also rejects ``bool``) and treats anything else as a miss
that recomputes from ``rel_friends`` / ``rel_blocked``.

Scalar/attribute assertions only; no sleeps.
"""

from unittest.mock import patch

import pytest

from src.core.relationships.manager.blocking import BlockingMixin
from src.core.relationships.manager.friends import FriendsMixin
from src.core.relationships.manager.helpers import _strict_cached_id_list

pytestmark = [pytest.mark.unit, pytest.mark.relationships]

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

_BAD_VALUES = _BAD_LISTS + ["42", 42, 42.9, True, {"42": None}]


class _DB:
    """Fake DB answering both friend and two-way blocked lookups."""

    def __init__(self, friends=None, blocks=None):
        self.friends = friends or {}
        self.blocks = blocks or []  # list of (blocker_id, blocked_id)
        self.queries = []

    def fetch_all(self, sql, params=None):
        self.queries.append((sql, tuple(params or ())))
        params = tuple(params or ())
        rows = []
        if "rel_friends" in sql:
            for uid in params:
                for fid in self.friends.get(uid, ()):
                    rows.append({"user_id": uid, "friend_id": fid})
        elif "rel_blocked" in sql:
            wanted = set(params)
            for blocker, blocked in self.blocks:
                if blocker in wanted or blocked in wanted:
                    rows.append({"blocker_id": blocker, "blocked_id": blocked})
        return rows


def _friends_manager(db):
    mgr = object.__new__(FriendsMixin)
    mgr._db = db
    return mgr


def _blocking_manager(db):
    mgr = object.__new__(BlockingMixin)
    mgr._db = db
    return mgr


# --- helper: plain-int lists hydrate, everything else is a miss -------------


def test_strict_cached_id_list_accepts_plain_int_lists():
    assert _strict_cached_id_list([10, 20]) == [10, 20]
    assert _strict_cached_id_list([]) == []
    assert _strict_cached_id_list((10, 20)) == [10, 20]


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_strict_cached_id_list_rejects_coerced_values(bad):
    assert _strict_cached_id_list(bad) is None


# --- get_friend_ids_bulk ------------------------------------------------------


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_friend_ids_are_recomputed(bad):
    """``int(True)``/``int(42.9)``/``int("042")`` must not grant friend
    1/42; the authoritative rows (friend 77 only) decide instead."""
    db = _DB(friends={USER: [77]})
    mgr = _friends_manager(db)
    with (
        patch(
            "src.core.relationships.manager.friends.cache_get_many",
            return_value={f"user_friends:int:{USER}": bad},
        ),
        patch("src.core.relationships.manager.friends.cache_set"),
    ):
        assert mgr.get_friend_ids_bulk([USER]) == {USER: [77]}
    assert len(db.queries) == 1


def test_plain_int_cached_friend_ids_still_hydrate_without_db():
    db = _DB(friends={USER: [77]})
    mgr = _friends_manager(db)
    with (
        patch(
            "src.core.relationships.manager.friends.cache_get_many",
            return_value={f"user_friends:int:{USER}": [10, 20]},
        ),
        patch("src.core.relationships.manager.friends.cache_set"),
    ):
        assert mgr.get_friend_ids_bulk([USER]) == {USER: [10, 20]}
    assert db.queries == []


def test_empty_cached_friend_ids_still_hydrate_without_db():
    db = _DB(friends={USER: [77]})
    mgr = _friends_manager(db)
    with (
        patch(
            "src.core.relationships.manager.friends.cache_get_many",
            return_value={f"user_friends:int:{USER}": []},
        ),
        patch("src.core.relationships.manager.friends.cache_set"),
    ):
        assert mgr.get_friend_ids_bulk([USER]) == {USER: []}
    assert db.queries == []


# --- get_all_blocked_ids_bulk -------------------------------------------------


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_blocked_ids_are_recomputed(bad):
    """A coerced blocked list must not block user 1/42 (or, for a bare
    string, users 4 and 2); the authoritative rows (blocked 77 only)
    decide instead."""
    db = _DB(blocks=[(USER, 77)])
    mgr = _blocking_manager(db)
    with (
        patch(
            "src.core.relationships.manager.blocking.cache_get_many",
            return_value={f"user_blocked_all:int:{USER}": bad},
        ),
        patch("src.core.relationships.manager.blocking.cache_set"),
    ):
        assert mgr.get_all_blocked_ids_bulk([USER]) == {USER: [77]}
    assert len(db.queries) == 1


def test_plain_int_cached_blocked_ids_still_hydrate_without_db():
    db = _DB(blocks=[(USER, 77)])
    mgr = _blocking_manager(db)
    with (
        patch(
            "src.core.relationships.manager.blocking.cache_get_many",
            return_value={f"user_blocked_all:int:{USER}": [10, 20]},
        ),
        patch("src.core.relationships.manager.blocking.cache_set"),
    ):
        assert mgr.get_all_blocked_ids_bulk([USER]) == {USER: [10, 20]}
    assert db.queries == []
