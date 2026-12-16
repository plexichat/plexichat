"""Coerced elements in cached recipient audiences must be a miss, not a verdict.

``RecipientResolutionCache.get`` replayed a stored list verbatim, so a
corrupt ``[True]`` / ``["042"]`` / ``[42.9]`` entry reached the callers that
memoize through it -- the EventRouter presence-audience reader
(``_get_presence_recipients``), the DM-participant reader, the channel
recipient resolution and the voice audience -- as an audience verdict for
users 1/42. That is the same laundering the plain-int readers for
``presence_targets`` / member-id lists already reject. ``get`` now requires
every element to be a plain ``int`` (``type(x) is int``, rejecting bool);
anything else drops the entry and counts as a miss, so the caller recomputes
from its authoritative sources. Empty and plain-int lists still hydrate.

Scalar/attribute assertions only; no sleeps.
"""

from __future__ import annotations

import pytest

import src.core.events.router as router_module
from src.core.events.models import Event
from src.core.events.recipient_cache import RecipientResolutionCache
from src.core.events.router import (
    EventRouter,
    clear_presence_audience_cache,
)
from src.core.events.types import EventType

pytestmark = [pytest.mark.unit, pytest.mark.security]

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
    "42",
    42,
    42.9,
    True,
    {"42": None},
    None,
]


def _cache():
    return RecipientResolutionCache(ttl_seconds=100, clock=lambda: 0.0)


def _corrupt(cache, parts, bad):
    cache.put(parts, [7, 8])
    key = cache._key(parts)
    with cache._lock:
        cache._entries[key] = bad


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_recipients_are_a_miss(bad):
    cache = _cache()
    parts = ("scope", SUBJECT)
    _corrupt(cache, parts, bad)

    assert cache.get(parts) is None
    # The corrupt entry is dropped, not left to be replayed again.
    assert cache.stats()["size"] == 0
    assert cache.stats()["misses"] == 1

    # The recompute path (a fresh put) hydrates cleanly afterwards.
    cache.put(parts, [7, 8])
    assert cache.get(parts) == [7, 8]


def test_plain_int_cached_recipients_still_hydrate():
    cache = _cache()
    cache.put(("scope",), [7, 8])

    assert cache.get(("scope",)) == [7, 8]
    assert cache.stats()["hits"] == 1


def test_empty_cached_recipients_still_hydrate():
    cache = _cache()
    cache.put(("scope",), [])

    assert cache.get(("scope",)) == []
    assert cache.stats()["hits"] == 1


@pytest.fixture(autouse=True)
def _clean_presence_cache():
    clear_presence_audience_cache()
    yield
    clear_presence_audience_cache()


class _Relationships:
    def __init__(self, friends):
        self.friends = friends
        self.friend_calls = 0

    def get_friend_ids(self, user_id):
        self.friend_calls += 1
        return list(self.friends.get(user_id, []))

    def get_all_blocked_ids(self, user_id):
        return []


class _Servers:
    def get_all_shared_member_ids(self, user_id):
        return []


@pytest.mark.parametrize("bad", [[True], ["042"], [42.9], [7, "8"]])
def test_coerced_cached_presence_audience_is_recomputed(bad):
    rel = _Relationships({SUBJECT: [9102]})
    router = EventRouter(relationships_module=rel, servers_module=_Servers())
    event = Event(
        event_type=EventType.PRESENCE_UPDATE,
        data={"status": "online"},
        user_id=SUBJECT,
    )

    assert router.get_recipients(event) == [9102]
    assert rel.friend_calls == 1

    # Corrupt the warmed presence-audience entry in place.
    cache = router_module._presence_audience_cache
    with cache._lock:
        key = next(iter(cache._entries))
        cache._entries[key] = bad

    # The reader recomputes instead of replaying the coerced audience...
    assert router.get_recipients(event) == [9102]
    assert rel.friend_calls == 2
    # ...and the recompute reprimes a plain-int audience that hydrates.
    assert router.get_recipients(event) == [9102]
    assert rel.friend_calls == 2
