"""A failed broker counter delete must not drop local rate-limit ownership.

``reset_rate_limit`` / ``reset_rate_limit_prefix`` used to pop their in-process
``_mem_rate_limits`` entries BEFORE deleting the authoritative ``counter:*``
keys in Valkey. A transient broker error left the shared counter live while
the worker reported the reset done: a check against a recovered shared tier
still saw the spent budget, while a worker that fell back to the local tier
had already forgotten it. The shared teardown now runs first and local
counter state is dropped only on success. All stubs are in-process; no real
Valkey and no sleeps are used.
"""

import fnmatch

import pytest

import src.core.database.cache.rate_limit as rl
from src.core.database.valkey_client import ValkeyOperationError

pytestmark = pytest.mark.unit

PREFIX = "search:per_user:"
KEY = f"{PREFIX}42"
FULL = f"{rl._COUNTER_KEY_PREFIX}{KEY}"


class _StubBroker:
    """In-process Valkey stand-in whose delete can be forced to fail."""

    def __init__(self, store, ok=False):
        self.store = dict(store)
        self.ok = ok
        self.delete_calls = []
        self.local_at_delete = []

    def keys(self, pattern):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
        # Local ownership must still be held when the broker teardown runs.
        self.local_at_delete.append(
            [k for k in rl._mem_rate_limits if k in keys]
        )
        if not self.ok:
            raise ValkeyOperationError("broker unavailable")
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                removed += 1
        return removed


@pytest.fixture
def broker(monkeypatch):
    client = _StubBroker({FULL: "spent"})
    monkeypatch.setattr(rl, "get_client", lambda: client)
    monkeypatch.setattr(rl, "is_available", lambda: True)
    with rl._mem_rate_limits_lock:
        rl._mem_rate_limits.clear()
        rl._mem_rate_limits[FULL] = [100.0]
    yield client
    with rl._mem_rate_limits_lock:
        rl._mem_rate_limits.clear()


def test_exact_reset_broker_error_keeps_local_counter(broker):
    assert rl.reset_rate_limit(KEY) is False
    assert broker.delete_calls == [(FULL,)]
    assert broker.local_at_delete == [[FULL]]
    assert broker.store[FULL] == "spent"
    assert rl._mem_rate_limits.get(FULL) == [100.0]

    broker.ok = True
    assert rl.reset_rate_limit(KEY) is True
    assert len(broker.delete_calls) == 2
    assert FULL not in broker.store
    assert FULL not in rl._mem_rate_limits
    # Broker teardown still ran while local ownership was held.
    assert broker.local_at_delete[-1] == [FULL]


def test_prefix_reset_broker_error_keeps_local_counters(broker):
    second = f"{rl._COUNTER_KEY_PREFIX}{PREFIX}99"
    broker.store[second] = "spent"
    with rl._mem_rate_limits_lock:
        rl._mem_rate_limits[second] = [100.0]

    # Failed shared teardown: report zero removals, keep every local counter.
    assert rl.reset_rate_limit_prefix(PREFIX) == 0
    assert FULL in broker.store and second in broker.store
    assert rl._mem_rate_limits.get(FULL) == [100.0]
    assert rl._mem_rate_limits.get(second) == [100.0]
    assert all(FULL in seen for seen in broker.local_at_delete)

    broker.ok = True
    assert rl.reset_rate_limit_prefix(PREFIX) == 2
    assert FULL not in broker.store and second not in broker.store
    assert FULL not in rl._mem_rate_limits
    assert second not in rl._mem_rate_limits
