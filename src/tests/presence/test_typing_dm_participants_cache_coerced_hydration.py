"""Coerced elements in cached DM typing participants must be a miss.

``_TypingDmParticipantsCache.get`` replayed its stored participant-id list
verbatim, so a corrupt ``[True]`` / ``["042"]`` / ``[42.9]`` entry reached
``_get_channel_recipients`` (and its ``int()``-coercing block filter /
typing dispatcher) as an audience verdict for users 1/42 the authoritative
``get_participants`` rows never attested. That is the same laundering the
plain-int readers for ``RecipientResolutionCache`` / member-id lists /
``presence_targets`` already reject. ``get`` now requires every element to
be a plain ``int`` (``type(x) is int``, rejecting bool); anything else
drops the entry and counts as a miss, so the caller reloads from
``get_participants``. Empty and plain-int lists still hydrate.

Scalar/attribute assertions only; no sleeps.
"""

from __future__ import annotations

import pytest

import src.api.websocket.handlers.presence as hp

pytestmark = [pytest.mark.unit, pytest.mark.security]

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
    "42",
    42,
    42.9,
    True,
    {"42": None},
    None,
]


def _cache():
    return hp._TypingDmParticipantsCache(
        max_entries=16, ttl_seconds=100.0, clock=lambda: 0.0
    )


def _corrupt(cache, parts, bad):
    cache.put(parts, [7, 8])
    with cache._lock:
        stored_at, generation, _value = cache._entries[parts]
        cache._entries[parts] = (stored_at, generation, bad)


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_dm_participants_are_a_miss(bad):
    cache = _cache()
    parts = (1, 9001)
    _corrupt(cache, parts, bad)

    assert cache.get(parts) is None
    # The corrupt entry is dropped, not left to be replayed again.
    assert cache.stats()["size"] == 0
    assert cache.stats()["misses"] == 1

    # The recompute path (a fresh put) hydrates cleanly afterwards.
    cache.put(parts, [7, 8])
    assert cache.get(parts) == [7, 8]


def test_plain_int_cached_dm_participants_still_hydrate():
    cache = _cache()
    cache.put((1, 9001), [7, 8])

    assert cache.get((1, 9001)) == [7, 8]
    assert cache.stats()["hits"] == 1


def test_empty_cached_dm_participants_still_hydrate():
    cache = _cache()
    cache.put((1, 9001), [])

    assert cache.get((1, 9001)) == []
    assert cache.stats()["hits"] == 1
