"""Coerced elements in cached channel-audience rosters must not replay.

``get_cached_channel_members`` is the remaining member-id-list reader in
the same family as ``get_cached_member_user_ids`` /
``get_cached_shared_member_ids``: it replayed its cached roster verbatim,
so a corrupt ``[True]`` / ``["042"]`` / ``[42.9]`` entry (or a non-list
payload iterated character-by-character) reached the message fan-out --
whose ``channels.view`` walk binds roster ids as user ids and whose
dispatchers ``int()``-coerce recipients -- as a broadcast verdict for
users 1/42 the authoritative ``srv_members`` rows never attested. The
reader now requires every element to be a plain ``int``: a corrupt cached
entry counts as a miss and is recomputed from the source, and a source
result that is not a plain-int roster fails closed with an empty
audience (cached like a failed lookup) instead of being stored and
replayed.

Scalar/attribute assertions only; no sleeps.
"""

from __future__ import annotations

import pytest

from src.core.servers.manager import channel_audience_cache as cachemod
from src.core.servers.manager.channel_audience_cache import (
    get_cached_channel_members,
    invalidate_channel_audience_cache,
)

pytestmark = [pytest.mark.unit, pytest.mark.security]

SERVER = 7012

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
    "not-a-list",
    {"7": None},
    42,
]


@pytest.fixture(autouse=True)
def _clean_cache():
    invalidate_channel_audience_cache()
    yield
    invalidate_channel_audience_cache()


class _Servers:
    def __init__(self, members):
        self.members = list(members)
        self.member_calls = 0

    def get_member_user_ids(self, sid):
        self.member_calls += 1
        return list(self.members)


def _corrupt_entry(servers, bad):
    get_cached_channel_members(servers, SERVER)
    key = (servers, SERVER)
    with cachemod._channel_audience_cache._lock:
        _exp, _value, size = cachemod._channel_audience_cache._data[key]
        cachemod._channel_audience_cache._data[key] = (_exp, bad, size)


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_channel_roster_is_recomputed(bad):
    servers = _Servers([7, 8])
    _corrupt_entry(servers, bad)
    calls_before = servers.member_calls

    assert get_cached_channel_members(servers, SERVER) == [7, 8]
    # The corrupt entry was a miss: exactly one recomputation, and the
    # reprimed plain-int roster hydrates without another source call.
    assert servers.member_calls == calls_before + 1
    assert get_cached_channel_members(servers, SERVER) == [7, 8]
    assert servers.member_calls == calls_before + 1


def test_plain_int_cached_channel_roster_still_hydrates_without_source():
    servers = _Servers([1, 2])
    assert get_cached_channel_members(servers, SERVER) == [1, 2]
    servers.members = [9]
    assert get_cached_channel_members(servers, SERVER) == [1, 2]
    assert servers.member_calls == 1


def test_empty_cached_channel_roster_still_hydrates_without_source():
    servers = _Servers([])
    assert get_cached_channel_members(servers, SERVER) == []
    servers.members = [9]
    assert get_cached_channel_members(servers, SERVER) == []
    assert servers.member_calls == 1


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_source_roster_fails_closed_empty(bad):
    servers = _Servers([7, 8])
    servers.members = bad

    assert get_cached_channel_members(servers, SERVER) == []
    # Cached fail-closed like a failed lookup: no source replay, no
    # poisoned coerced roster served on the next broadcast either.
    assert get_cached_channel_members(servers, SERVER) == []
    assert servers.member_calls == 1
