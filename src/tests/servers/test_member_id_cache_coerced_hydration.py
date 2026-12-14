"""Coerced elements in cached member-id lists must be a miss, not a verdict.

``get_cached_member_user_ids`` / ``get_cached_shared_member_ids`` guard
against a corrupt (non-list) payload but replayed a list payload verbatim,
so ``[True]`` / ``["042"]`` / ``[42.9]`` reached the ``int()``-coercing
fan-out callers (presence targets, presence/profile gates, gateway
audiences) as a membership verdict for users 1/42 -- the same laundering
the strict readers for ``user_friends`` / ``user_blocked_all`` /
``presence_targets`` already reject. Both getters now require every
element to be a plain ``int``; anything else is ``_MISS`` and the caller
recomputes from the authoritative ``srv_members`` rows.

Scalar/attribute assertions only; no sleeps.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.core.servers.manager import member_id_cache as midc
from src.core.servers.manager import shared_member_cache as smc
from src.core.servers.manager.member_ops import MemberOpsMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

SERVER = 7011
SUBJECT = 9101

_BAD_VALUES = [
    [True],
    [False],
    [42.9],
    [42.0],
    ["42"],
    ["042"],
    [None],
    [[42]],
    [{"id": 42}],
    [7, True],
    [7, "8"],
]


@pytest.fixture(autouse=True)
def _clean_caches():
    midc.invalidate_member_id_cache()
    smc.invalidate_shared_member_cache()
    yield
    midc.invalidate_member_id_cache()
    smc.invalidate_shared_member_cache()


class _MemberDB:
    def __init__(self, roster):
        self.roster = list(roster)
        self.calls = 0

    def fetch_all(self, query, params=None):
        self.calls += 1
        assert "srv_members" in query
        return [{"user_id": uid} for uid in self.roster]


class _SharedDB:
    def __init__(self, shared):
        self.shared = list(shared)
        self.calls = 0

    def fetch_all(self, query, params):
        self.calls += 1
        assert "srv_members" in query and "JOIN" in query
        return [{"user_id": uid} for uid in self.shared]


def _member_call(db):
    return MemberOpsMixin.get_member_user_ids(SimpleNamespace(_db=db), SERVER)


def _shared_call(db):
    return MemberOpsMixin.get_all_shared_member_ids(
        SimpleNamespace(_db=db), SUBJECT
    )


def _corrupt_member_entry(bad):
    midc.prime_member_user_ids(SERVER, None, [7, 8])
    key = (SERVER, None)
    with midc._member_id_cache._lock:
        _exp, _value, size = midc._member_id_cache._data[key]
        midc._member_id_cache._data[key] = (_exp, bad, size)


def _corrupt_shared_entry(bad):
    smc.prime_shared_member_ids(SUBJECT, [7, 8])
    with smc._shared_member_cache._lock:
        _exp, _value, size = smc._shared_member_cache._data[SUBJECT]
        smc._shared_member_cache._data[SUBJECT] = (_exp, bad, size)


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_member_ids_are_recomputed(bad):
    db = _MemberDB([7, 8])
    _corrupt_member_entry(bad)

    assert midc.get_cached_member_user_ids(SERVER) is midc._MISS
    assert _member_call(db) == [7, 8]
    assert db.calls == 1
    # The recompute reprimes a plain-int roster that hydrates cleanly.
    assert midc.get_cached_member_user_ids(SERVER) == [7, 8]


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_shared_member_ids_are_recomputed(bad):
    db = _SharedDB([7, 8])
    _corrupt_shared_entry(bad)

    assert smc.get_cached_shared_member_ids(SUBJECT) is smc._MISS
    assert _shared_call(db) == [7, 8]
    assert db.calls == 1
    assert smc.get_cached_shared_member_ids(SUBJECT) == [7, 8]


def test_plain_int_cached_member_ids_still_hydrate_without_db():
    db = _MemberDB([1, 2])
    midc.prime_member_user_ids(SERVER, None, [7, 8])

    assert _member_call(db) == [7, 8]
    assert db.calls == 0


def test_plain_int_cached_shared_member_ids_still_hydrate_without_db():
    db = _SharedDB([1, 2])
    smc.prime_shared_member_ids(SUBJECT, [7, 8])

    assert _shared_call(db) == [7, 8]
    assert db.calls == 0


def test_empty_cached_member_ids_still_hydrate_without_db():
    db = _MemberDB([1, 2])
    midc.prime_member_user_ids(SERVER, None, [])

    assert midc.get_cached_member_user_ids(SERVER) == []
    assert _member_call(db) == []
    assert db.calls == 0


def test_empty_cached_shared_member_ids_still_hydrate_without_db():
    db = _SharedDB([1, 2])
    smc.prime_shared_member_ids(SUBJECT, [])

    assert smc.get_cached_shared_member_ids(SUBJECT) == []
    assert _shared_call(db) == []
    assert db.calls == 0
