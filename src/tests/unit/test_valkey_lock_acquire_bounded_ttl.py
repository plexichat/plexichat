"""Bounded expiry on distributed lock acquisition (SET NX with EX).

A SET NX lock with no bounded expiry can never be reclaimed: a worker that
crashes while holding it blocks every peer forever. Acquisition now derives
its expiry from the same bounded helper used by renewal, refuses to issue
SET NX when no valid TTL exists, and keeps an owner token with token-guarded
(fail-closed) release.

In-process stubs only: no real Valkey, no threads, no sleeps.
"""

import asyncio
import importlib

import pytest

from src.core.database.valkey_client.lock import LockMixin, _MAX_LOCK_TTL_MS

KEY = "scale:lock"


class _Store:
    """Minimal atomic keyspace: SET NX with a bounded expiry."""

    def __init__(self):
        self.value = None
        self.expiry_ms = None
        self.set_calls = []
        self.release_calls = []

    def set_nx(self, key, value, ttl_ms):
        self.set_calls.append((key, value, ttl_ms))
        if self.value is not None:
            return False
        self.value = value
        self.expiry_ms = ttl_ms
        return True

    def release_if_owned(self, key, token):
        self.release_calls.append((key, token))
        if self.value != token:
            return 0
        self.value = self.expiry_ms = None
        return 1


class _Client:
    def __init__(self, store):
        self.store = store

    def set(self, key, value, conditional_set=None, expiry=None):
        glide = importlib.import_module("glide_sync")
        assert conditional_set is glide.ConditionalChange.ONLY_IF_DOES_NOT_EXIST
        # Absence of an ExpirySet here would mean a forever-held claim.
        assert isinstance(expiry, glide.ExpirySet)
        assert expiry.expiry_type is glide.ExpiryType.MILLSEC
        ttl_ms = float(expiry.value)
        acquired = self.store.set_nx(str(key), str(value), ttl_ms)
        return b"OK" if acquired else None

    def invoke_script(self, script, keys=None, args=None):
        token = args[0]
        if isinstance(token, bytes):
            token = token.decode("utf-8")
        return self.store.release_if_owned(keys[0], token)


class _AsyncClient(_Client):
    async def set(self, *args, **kwargs):
        return super().set(*args, **kwargs)

    async def invoke_script(self, *args, **kwargs):
        return super().invoke_script(*args, **kwargs)


class _Harness(LockMixin):
    def __init__(self, client=None, aclient=None):
        self.enabled = True
        self._client = client
        self._connected = client is not None
        self._aclient = aclient
        self._aconnected = aclient is not None
        self._pubsub_handle = None
        self.key_prefix = "test:"
        self.worker_id = "worker"


def _token(store):
    assert store.set_calls
    return store.set_calls[-1][1]


def test_acquire_clamps_unbounded_ttl_and_keeps_owner_token():
    store = _Store()
    lock = _Harness(client=_Client(store))
    token = lock.acquire_lock(KEY, timeout=0.5, lock_timeout=_MAX_LOCK_TTL_MS * 10)

    assert isinstance(token, str) and len(token) >= 16
    assert token == _token(store)
    assert store.expiry_ms == _MAX_LOCK_TTL_MS
    assert len(store.set_calls) == 1


@pytest.mark.parametrize("bad", [None, 0, -1, "bogus"])
def test_invalid_ttl_fails_closed_without_issuing_set_nx(bad):
    store = _Store()
    lock = _Harness(client=_Client(store))
    assert lock.acquire_lock(KEY, timeout=0.5, lock_timeout=bad) is None
    assert store.set_calls == []
    assert store.value is None


def test_default_ttl_is_bounded_and_positive():
    store = _Store()
    lock = _Harness(client=_Client(store))
    assert lock.acquire_lock(KEY, timeout=0.5)
    assert 0 < store.expiry_ms <= _MAX_LOCK_TTL_MS


def test_release_is_owner_validated_and_empty_token_fails_closed():
    store = _Store()
    lock = _Harness(client=_Client(store))
    token = lock.acquire_lock(KEY, timeout=0.5)

    # A stale/foreign holder cannot free another worker's claim.
    assert lock.release_lock(KEY, "someone-else") is False
    assert store.value == token
    # Missing token never reaches the broker.
    before = list(store.release_calls)
    assert lock.release_lock(KEY, "") is False
    assert store.release_calls == before
    # The owner releases cleanly.
    assert lock.release_lock(KEY, token) is True
    assert store.value is None


def test_async_acquire_clamps_ttl_and_releases_by_token():
    store = _Store()
    lock = _Harness(aclient=_AsyncClient(store))

    async def run():
        token = await lock.aacquire_lock(
            KEY, timeout=0.5, lock_timeout=_MAX_LOCK_TTL_MS + 1
        )
        assert token and token == _token(store)
        assert store.expiry_ms == _MAX_LOCK_TTL_MS
        assert await lock.arelease_lock(KEY, token) is True
        assert store.value is None
        assert await lock.aacquire_lock(KEY, timeout=0.5, lock_timeout=0) is None
        assert len(store.set_calls) == 1

    asyncio.run(run())
