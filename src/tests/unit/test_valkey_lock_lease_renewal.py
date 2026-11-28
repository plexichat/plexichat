"""Regressions for distributed-lock lease renewal across workers.

A lock held only by a TTL can be silently reclaimed once the TTL elapses:
another worker's SET NX succeeds while the original holder may still be
writing. Two in-process LockMixin instances share one deterministic in-memory
keyspace here (no Valkey, no real clock waits) to pin the guarantees:
renewal extends only the caller's own lease, bounds the TTL it grants, and
fails closed once the lease was lost.
"""

import importlib

import pytest

from src.core.database.valkey_client import lock as lock_module
from src.core.database.valkey_client.lock import LockMixin, _MAX_LOCK_TTL_MS


class _SharedLeaseStore:
    """Stand-in for the Valkey keyspace; expiry/reclaim is driven explicitly."""

    def __init__(self):
        self.value = {}
        self.ttl_ms = {}
        self.renew_calls = []

    def set_nx(self, key, token, ttl_ms):
        if key in self.value:
            return False
        self.value[key] = token
        self.ttl_ms[key] = ttl_ms
        return True

    def renew_if_owned(self, key, token, ttl_ms):
        if self.value.get(key) != token:
            return 0
        self.ttl_ms[key] = ttl_ms
        self.renew_calls.append((key, token, ttl_ms))
        return 1

    def reclaim(self, key, token):
        """Model TTL expiry followed by another worker's successful SET NX."""
        self.value[key] = token
        self.ttl_ms[key] = 30_000


class _FakeSyncClient:
    def __init__(self, store):
        self.store = store

    def set(self, key, value, conditional_set=None, expiry=None):
        glide_sync = importlib.import_module("glide_sync")
        assert expiry.expiry_type == glide_sync.ExpiryType.MILLSEC
        acquired = self.store.set_nx(str(key), str(value), float(expiry.value))
        return b"OK" if acquired else None

    def invoke_script(self, script, keys=None, args=None):
        assert len(args) == 2
        token = args[0]
        if isinstance(token, bytes):
            token = token.decode("utf-8")
        ttl = args[1]
        if isinstance(ttl, bytes):
            ttl = int(ttl)
        return self.store.renew_if_owned(keys[0], token, int(ttl))


class _FakeAsyncClient(_FakeSyncClient):
    async def set(self, *args, **kwargs):
        return super().set(*args, **kwargs)

    async def invoke_script(self, *args, **kwargs):
        return super().invoke_script(*args, **kwargs)


class _Worker(LockMixin):
    """One in-process service instance with injected state, no real connection."""

    def __init__(self, client=None, aclient=None, prefix="test:"):
        self.enabled = True
        self._client = client
        self._connected = client is not None
        self._aclient = aclient
        self._aconnected = aclient is not None
        self._pubsub_handle = None
        self.key_prefix = prefix
        self.worker_id = "worker"


@pytest.fixture(autouse=True)
def _no_retry_wait(monkeypatch):
    """Keep the tests free of sleeps even if an acquire is ever contended."""
    monkeypatch.setattr(lock_module, "_retry_delay", lambda *a, **k: 0.0)


KEY = "test:lock:job"


def test_renewal_extends_only_the_owners_own_lease():
    store = _SharedLeaseStore()
    first = _Worker(client=_FakeSyncClient(store))
    second = _Worker(client=_FakeSyncClient(store))

    token = first.acquire_lock("job", timeout=1.0, lock_timeout=30_000)
    assert isinstance(token, str)
    assert store.value[KEY] == token
    assert store.ttl_ms[KEY] == 30_000

    assert first.renew_lock("job", token, lock_timeout=60_000) is True
    assert store.value[KEY] == token
    assert store.ttl_ms[KEY] == 60_000
    assert len(store.renew_calls) == 1
    assert store.renew_calls[0] == (KEY, token, 60_000)


def test_renewal_fails_closed_after_lease_is_reclaimed():
    store = _SharedLeaseStore()
    stale = _Worker(client=_FakeSyncClient(store))
    current = _Worker(client=_FakeSyncClient(store))

    stale_token = stale.acquire_lock("job", timeout=1.0, lock_timeout=30_000)
    assert isinstance(stale_token, str)

    # The original TTL elapsed and the second instance took the key while the
    # first was still doing work.
    store.reclaim(KEY, "second-worker-token")
    assert stale.renew_lock("job", stale_token, lock_timeout=60_000) is False
    assert store.renew_calls == []
    assert store.value[KEY] == "second-worker-token"
    assert store.ttl_ms[KEY] == 30_000

    assert current.renew_lock("job", "second-worker-token", lock_timeout=45_000) is True
    assert store.value[KEY] == "second-worker-token"
    assert store.ttl_ms[KEY] == 45_000
    assert len(store.renew_calls) == 1


def test_renewal_ttl_is_bounded_and_invalid_requests_fail_closed():
    store = _SharedLeaseStore()
    worker = _Worker(client=_FakeSyncClient(store))
    token = worker.acquire_lock("job", timeout=1.0, lock_timeout=30_000)
    assert isinstance(token, str)

    assert (
        worker.renew_lock("job", token, lock_timeout=_MAX_LOCK_TTL_MS + 10_000) is True
    )
    assert store.ttl_ms[KEY] == _MAX_LOCK_TTL_MS
    assert len(store.renew_calls) == 1

    calls_before = list(store.renew_calls)
    assert worker.renew_lock("job", token, lock_timeout=0) is False
    assert worker.renew_lock("job", token, lock_timeout=-5) is False
    assert worker.renew_lock("job", token, lock_timeout="not-a-number") is False
    assert worker.renew_lock("job", "", lock_timeout=30_000) is False
    assert store.renew_calls == calls_before
    assert store.ttl_ms[KEY] == _MAX_LOCK_TTL_MS


@pytest.mark.asyncio
async def test_async_renewal_fails_closed_after_claim_changes():
    store = _SharedLeaseStore()
    first = _Worker(aclient=_FakeAsyncClient(store))
    second = _Worker(aclient=_FakeAsyncClient(store))
    token = await first.aacquire_lock("job", timeout=1.0, lock_timeout=30_000)
    assert isinstance(token, str)
    assert await first.arenew_lock("job", token, lock_timeout=60_000) is True
    assert store.ttl_ms[KEY] == 60_000

    second_token = second.worker_id + "-token"
    store.reclaim(KEY, second_token)
    assert await first.arenew_lock("job", token, lock_timeout=60_000) is False
    assert store.value[KEY] == second_token
    assert store.ttl_ms[KEY] == 30_000
    assert await second.arenew_lock("job", second_token, lock_timeout=20_000) is True
    assert store.ttl_ms[KEY] == 20_000
