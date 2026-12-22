"""``@cached(...).invalidate`` must target the keys the wrapper really writes.

The wrapper drops a bound ``self`` when it builds a cache key, and
``invalidate`` reused that rule unconditionally. Called in its natural bound
form (``instance.method.invalidate(uid)``) there is no ``self`` in ``args``, so
the only real argument was dropped and the bare prefix key -- which the wrapper
never writes -- was evicted instead: a silent no-op. The same invalidator is
also reached with an explicit instance through a ``functools.wraps`` reader
(the relationships manager's strict id readers), which must keep working.

Entries of one logical call can also be filed under several keys
(``thing:int:<uid>`` and ``thing:int:<uid>:limit:int:<n>``); invalidation
covers the base key and its ``:*`` namespace so a new variant cannot be missed.
"""

from __future__ import annotations

import functools

import pytest

from src.core.database.cache import decorators
from src.core.database.cache.decorators import cached, reset_flight_state_internal

pytestmark = pytest.mark.unit


class _Thing:
    calls = 0

    @cached(ttl=60, prefix="inv_thing")
    def read(self, user_id, limit=None):
        type(self).calls += 1
        return [int(user_id), limit]


def _strict_reader(cached_reader):
    """Mirror ``relationships.manager.helpers._strict_cached_id_reader``."""
    invalidate = getattr(cached_reader, "invalidate", None)

    @functools.wraps(cached_reader)
    def reader(self, user_id):
        value = cached_reader(self, user_id)
        if value == "bad":
            invalidate(self, user_id)
            value = cached_reader(self, user_id)
        return value

    return reader


class _WrappedThing:
    calls = 0

    @_strict_reader
    @cached(ttl=60, prefix="inv_wrapped")
    def read(self, user_id):
        type(self).calls += 1
        return "bad" if type(self).calls == 1 else "good"


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)
    reset_flight_state_internal()
    _Thing.calls = 0
    _WrappedThing.calls = 0
    yield
    reset_flight_state_internal()


def test_bound_invalidate_evicts_real_key_and_variants():
    thing = _Thing()
    assert thing.read(42) == [42, None]
    assert thing.read(42, 7) == [42, 7]
    assert _Thing.calls == 2

    # Bound form: ``self`` is not in the arguments.
    thing.read.invalidate(42)

    assert thing.read(42) == [42, None]
    assert thing.read(42, 7) == [42, 7]
    assert _Thing.calls == 4


def test_explicit_self_invalidate_evicts_real_key():
    thing = _Thing()
    assert thing.read(42) == [42, None]

    _Thing.read.invalidate(thing, 42)

    assert thing.read(42) == [42, None]
    assert _Thing.calls == 2


def test_wraps_reader_explicit_self_invalidate_still_evicts():
    thing = _WrappedThing()
    assert thing.read(42) == "good"
    assert _WrappedThing.calls == 2


def test_no_arg_invalidate_does_not_wipe_the_namespace():
    thing = _Thing()
    thing.read(42)
    thing.read(43)

    thing.read.invalidate()

    # No argument means no identity to scope a namespace sweep to: both
    # entries survive (only the never-written bare prefix key is touched).
    assert thing.read(42) == [42, None]
    assert thing.read(43) == [43, None]
    assert _Thing.calls == 2
