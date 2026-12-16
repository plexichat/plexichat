"""Cached presence audiences must not pass coerced id types.

``_get_presence_targets`` is the remaining single-user cached id-list
reader in the same family as the relationship friend/blocked getters:
``@cached`` returns the peer-writable shared-cache entry
(``presence_targets:int:*``) verbatim, so a stored ``[True]`` /
``["042"]`` / ``[42.9]`` reached recipient handling -- ``int()``-coercing
dispatchers turned it into a presence verdict for user 1/42, and
membership checks matched the coerced values directly. The reader now
applies the same plain-int discipline as ``_strict_cached_id_reader``
for friends/blocked: anything but a list/tuple of plain ``int``
elements is a miss recomputed from the authoritative audience query.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

import src.api.routes.presence as presence_routes
from src.core.database import invalidate_cached
from src.core.database.cache.base import mem_cache_set
from src.core.database.cache.serialization import generate_cache_key

pytestmark = [pytest.mark.presence, pytest.mark.security]

SUBJECT = 9101
FRIEND = 9102
SHARED = 9103

_BAD_VALUES = [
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
    "42",
    42,
    42.9,
    True,
    {"42": None},
]


class _Relationships:
    def __init__(self):
        self.friend_calls = 0

    def get_friend_ids(self, _user_id):
        self.friend_calls += 1
        return [FRIEND]

    def get_all_blocked_ids(self, _user_id):
        return []


class _Servers:
    def get_all_shared_member_ids(self, _user_id):
        return [SHARED]


@pytest.fixture(autouse=True)
def _clear_target_cache():
    key = generate_cache_key("presence_targets", SUBJECT)
    invalidate_cached(key)
    yield
    invalidate_cached(key)


def _wire(monkeypatch, relationships):
    monkeypatch.setattr(presence_routes.api, "get_relationships", lambda: relationships)
    monkeypatch.setattr(presence_routes.api, "get_servers", lambda: _Servers())


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_presence_targets_are_recomputed(monkeypatch, bad):
    rel = _Relationships()
    _wire(monkeypatch, rel)
    mem_cache_set(generate_cache_key("presence_targets", SUBJECT), bad, 300)

    targets = presence_routes._get_presence_targets(SUBJECT)

    assert set(targets) == {FRIEND, SHARED}
    assert all(type(uid) is int for uid in targets)
    assert rel.friend_calls == 1


def test_plain_int_cached_presence_targets_still_hydrate_without_db(monkeypatch):
    rel = _Relationships()
    _wire(monkeypatch, rel)
    mem_cache_set(generate_cache_key("presence_targets", SUBJECT), [10, 20], 300)

    assert presence_routes._get_presence_targets(SUBJECT) == [10, 20]
    assert rel.friend_calls == 0


def test_empty_cached_presence_targets_still_hydrate_without_db(monkeypatch):
    rel = _Relationships()
    _wire(monkeypatch, rel)
    mem_cache_set(generate_cache_key("presence_targets", SUBJECT), [], 300)

    assert presence_routes._get_presence_targets(SUBJECT) == []
    assert rel.friend_calls == 0


def test_presence_targets_invalidate_drops_cached_entry(monkeypatch):
    rel = _Relationships()
    _wire(monkeypatch, rel)
    mem_cache_set(generate_cache_key("presence_targets", SUBJECT), [10, 20], 300)

    assert presence_routes._get_presence_targets(SUBJECT) == [10, 20]
    invalidate = getattr(presence_routes._get_presence_targets, "invalidate", None)
    assert callable(invalidate)
    invalidate(SUBJECT)

    assert set(presence_routes._get_presence_targets(SUBJECT)) == {FRIEND, SHARED}
    assert rel.friend_calls == 1
