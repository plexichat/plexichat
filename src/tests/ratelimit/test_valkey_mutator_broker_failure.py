"""Broker errors during locked counter mutations must fail closed.

``_locked_update`` / ``_alocked_update`` caught a broker exception raised by
the read-modify-write and returned the caller's benign ``default`` (e.g. ``0``
bytes counted against an abuse quota) while the authoritative shared bucket
was unchanged. Callers therefore believed the deduction had been applied -- a
multi-node fail-open gap that multiplied an attacker's budget by the number of
contending workers. Both paths now raise ``RateLimitStoreUnavailable`` so the
manager denies the request. All stubs are in-process; no real Valkey and no
sleeps are used.
"""

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.database.valkey_client import ValkeyError, ValkeyOperationError
from src.core.ratelimit.exceptions import RateLimitStoreUnavailable
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = pytest.mark.unit

_MUTATORS = [
    ("increment", ("hits", 5)),
    ("get_and_set", ("hits", 5)),
    ("add_to_list", ("hits", 5)),
    ("trim_list", ("hits", 5)),
]

_ASYNC_MUTATORS = [
    ("aincrement", ("hits", 5)),
    ("aget_and_set", ("hits", 5)),
    ("aadd_to_list", ("hits", 5)),
    ("atrim_list", ("hits", 5)),
]


class _WriteFailClient:
    """Grants the lock but rejects the authoritative write with a broker error."""

    def __init__(self, exc):
        self.exc = exc
        self.data = {}
        self.released = 0
        self.token = "tok"

    def acquire_lock(self, key, timeout=1.0):
        return self.token

    def release_lock(self, key, token=None):
        assert token == self.token
        self.released += 1

    def get_json(self, key):
        return dict(self.data.get(key) or {})

    def set_json(self, key, state, ttl=None):
        raise self.exc

    # Best-effort cap prune only; keep these harmless.
    def keys(self, pattern):
        return []

    def ttl(self, key):
        return 86400

    def delete(self, *keys):
        return 0


class _AsyncWriteFailClient(_WriteFailClient):
    async def aacquire_lock(self, key, timeout=1.0):
        return self.token

    async def arelease_lock(self, key, token=None):
        self.release_lock(key, token)

    async def aget_json(self, key):
        return self.get_json(key)

    async def aset_json(self, key, state, ttl=None):
        raise self.exc

    async def akeys(self, pattern="*"):
        return []

    async def attl(self, key):
        return 86400

    async def adelete(self, *keys):
        return 0


def _wire(monkeypatch, client):
    monkeypatch.setattr(valkey_module, "get_client", lambda: client)
    monkeypatch.setattr(valkey_module, "is_available", lambda: True)


@pytest.mark.parametrize("method,args", _MUTATORS)
def test_blocking_mutator_broker_error_raises(monkeypatch, method, args):
    client = _WriteFailClient(ValkeyOperationError("broker unavailable"))
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    with pytest.raises(RateLimitStoreUnavailable, match="bucket write failed"):
        getattr(storage, method)("abuse:quota", *args)

    # Authoritative state unchanged; the held lock is still released.
    assert client.data == {}
    assert client.released == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("method,args", _ASYNC_MUTATORS)
async def test_async_mutator_broker_error_raises(monkeypatch, method, args):
    client = _AsyncWriteFailClient(ValkeyError("broker unavailable"))
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    with pytest.raises(RateLimitStoreUnavailable, match="bucket write failed"):
        await getattr(storage, method)("abuse:quota", *args)

    assert client.data == {}
    assert client.released == 1


@pytest.mark.parametrize("method,args", _MUTATORS)
def test_healthy_mutator_still_commits(monkeypatch, method, args):
    """A healthy write is unaffected: no fail-closed regression."""
    client = _WriteFailClient(ValkeyOperationError("unused"))
    client.set_json = lambda key, state, ttl=None: client.data.__setitem__(
        key, dict(state)
    )
    _wire(monkeypatch, client)
    storage = ValkeyStorage()

    getattr(storage, method)("abuse:quota", *args)

    assert len(client.data) == 1
    assert client.released == 1
