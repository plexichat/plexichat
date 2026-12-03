"""Cold misses of the admin position cache must coalesce (cache stampede).

``get_admin_max_position`` feeds the admin hierarchy gates
(``can_manage_admin`` / ``can_manage_role``).  On every request the actor's
position is resolved several times, and many admin requests overlap.  The
memoised loader runs ``MAX(r.position)`` over the actor's roles; it used to run
*outside* the lock with no in-flight registry, so N concurrent cold misses for
the same ``(db, admin_id)`` key each re-ran the aggregate independently -- a
thundering herd on the exact query the cache exists to avoid.

These tests pin the fix with a call counter + barrier: N concurrent cold
callers must collapse to one authoritative load, with identical results.  They
also pin the two invariants that make coalescing safe: distinct keys (different
admin ids) never share a load, and a failing load is shared as an error to
every waiter but never cached (so callers fail closed).

Run with: pytest -n 0 -m unit src/tests/unit/test_admin_position_cache_single_flight.py
"""

import threading
import time

import pytest

from src.core.admin import permission_cache

pytestmark = pytest.mark.unit

_N = 12


@pytest.fixture(autouse=True)
def _clean_cache():
    permission_cache.clear_position_cache()
    yield
    permission_cache.clear_position_cache()


class _Probe:
    """Loader that records calls and blocks until the test releases it."""

    def __init__(self, result=7, error=None):
        self.calls = []
        self.entered = threading.Event()
        self.gate = threading.Event()
        self.result = result
        self.error = error

    def loader(self):
        self.calls.append(1)
        self.entered.set()
        self.gate.wait(timeout=5)
        if self.error is not None:
            raise self.error
        return self.result


def _run_concurrent(db, keys, probe):
    """Release ``keys`` callers together, hold the leader open, then collect.

    Returns ``(threads, results, errors)``. All callers share one db identity,
    so same-key callers address the exact same cache key.
    """
    barrier = threading.Barrier(len(keys))
    results = {}
    errors = []

    def worker(key):
        try:
            barrier.wait()
            results[key] = permission_cache.get_cached_max_position(
                db, int(key), probe.loader, ttl=60.0
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(key,), name=f"pcf-{key}") for key in keys
    ]
    for thread in threads:
        thread.start()

    # Wait until the leader has entered the loader, then give any remaining
    # pre-fix callers ample time to enter it too before releasing the gate.
    deadline = time.monotonic() + 3
    while not probe.entered.is_set() and time.monotonic() < deadline:
        time.sleep(0.001)
    time.sleep(0.25)
    probe.gate.set()
    for thread in threads:
        thread.join(timeout=5)
    return threads, results, errors


def test_concurrent_cold_misses_collapse_to_one_load():
    """N concurrent cold callers cause ~1 aggregate load, not N.

    Before the fix every caller runs ``loader`` (each blocks on the gate until
    the test releases it), so ``len(probe.calls) == N`` and this fails. After
    the fix only the leader loads and the rest await its result.
    """
    probe = _Probe()
    threads, results, errors = _run_concurrent(object(), ["42"] * _N, probe)

    assert errors == []
    assert len(probe.calls) == 1, f"expected one collapsed load, got {len(probe.calls)}"
    assert results == {"42": 7}
    assert all(not t.is_alive() for t in threads)


def test_coalescing_is_scoped_per_key():
    """Different admin ids never share a load or a result."""
    probe = _Probe()
    _, results, errors = _run_concurrent(object(), ["101", "202"], probe)

    assert errors == []
    # Two distinct keys -> two independent loads, never one shared result.
    assert len(probe.calls) == 2
    assert results == {"101": 7, "202": 7}


def test_failed_load_is_shared_but_not_cached():
    """A cold load failure reaches every waiter and is never cached."""
    probe = _Probe(error=RuntimeError("db down"))
    _, _, errors = _run_concurrent(object(), ["77"] * 6, probe)

    assert len(errors) == 6, "every waiter must observe the failure"
    assert all(isinstance(exc, RuntimeError) for exc in errors)
    assert len(probe.calls) == 1, "waiters share the leader's failed load"
    # A failed load is not cached: the next call retries the authoritative read.
    assert (
        permission_cache.get_cached_max_position(object(), 77, lambda: 9, ttl=60.0) == 9
    )
