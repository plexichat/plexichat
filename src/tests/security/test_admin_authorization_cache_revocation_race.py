"""Admin authorization caches must not resurrect a value across a revocation.

Both bounded admin caches load outside their lock. When a privileged mutation
invalidates the store while a loader is still reading the old rows, the loader
used to write its pre-revocation value back with a *fresh* TTL: a revoked role
position / scope set stayed granted after the mutation returned. Both stores now
carry an invalidation generation; a load that spans a clear is retried against
the new state and is never cached.

Run with: pytest -n 0 src/tests/security/test_admin_authorization_cache_revocation_race.py
"""

import threading

import pytest

from src.core.admin import permission_cache, permission_grant_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.fixture(autouse=True)
def _isolated_caches():
    permission_cache.invalidate_position_cache()
    permission_grant_cache.invalidate_grant_cache()
    yield
    permission_cache.invalidate_position_cache()
    permission_grant_cache.invalidate_grant_cache()


class _Gate:
    """Blocks the first load until the revocation has committed."""

    def __init__(self):
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0
        self.lock = threading.Lock()

    def loader(self, stale, fresh):
        def _load():
            with self.lock:
                self.calls += 1
                n = self.calls
            if n == 1:
                self.started.set()
                self.release.wait(timeout=10.0)
                return stale
            return fresh

        return _load


def test_position_revocation_during_load_is_retried_and_not_cached():
    gate = _Gate()
    db, admin = object(), 42
    stale, fresh = 100, 5
    out = {}

    def _call():
        out["value"] = permission_cache.get_cached_max_position(
            db, admin, gate.loader(stale, fresh), ttl=60.0
        )

    worker = threading.Thread(target=_call)
    worker.start()
    assert gate.started.wait(timeout=10.0), "first load never started"

    # Privilege mutation demotes the admin while the first load is in flight.
    permission_cache.invalidate_position_cache()
    gate.release.set()
    worker.join(timeout=10.0)
    assert not worker.is_alive(), "load did not finish"

    assert out["value"] == fresh, "pre-revocation position was returned"
    assert gate.calls == 2, "the load was not retried after the revocation"
    # A later decision sees the fresh value; the stale one was never cached.
    assert (
        permission_cache.get_cached_max_position(db, admin, lambda: stale, ttl=60.0)
        == fresh
    )


def test_grant_revocation_during_load_is_retried_and_not_cached():
    gate = _Gate()
    db, credential, subject = object(), "cred", 7
    stale = frozenset({"admin.roles", "users.read"})
    fresh = frozenset()
    out = {}

    def _call():
        out["value"] = permission_grant_cache.get_cached_grants(
            db, credential, subject, gate.loader(stale, fresh), ttl=60.0
        )

    worker = threading.Thread(target=_call)
    worker.start()
    assert gate.started.wait(timeout=10.0), "first load never started"

    permission_grant_cache.invalidate_grant_cache()
    gate.release.set()
    worker.join(timeout=10.0)
    assert not worker.is_alive(), "load did not finish"

    assert out["value"] == fresh, "revoked scope set was returned"
    assert gate.calls == 2, "the load was not retried after the revocation"
    assert (
        permission_grant_cache.get_cached_grants(
            db, credential, subject, lambda: stale, ttl=60.0
        )
        == fresh
    )
