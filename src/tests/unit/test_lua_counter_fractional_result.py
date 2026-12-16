"""INCR/DECR counter replies: a fractional float must fail closed.

``CounterMixin`` wrapped every broker reply in bare ``int(...)``, so a
fractional float reply truncated into a plausible count (``int(1.5) == 1``,
``int(2.9) == 2``, ``int(-0.5) == 0``) and callers comparing the count
against a limit / epoch saw an undercounted value instead of a backend
fault. Mirrors the fractional rejections already in the lock
``_script_applied`` verdict and the INCR+EXPIRE rate-limit/antispam
counters: integer-valued floats (``1.0``) stay accepted, non-integer
floats (including inf/nan) raise ``ValkeyOperationError``.
"""

from __future__ import annotations

import threading

import pytest

from src.core.database.valkey_client.base import ValkeyOperationError
from src.core.database.valkey_client.counter import CounterMixin


class _PresetSyncClient:
    def __init__(self, result):
        self._result = result

    def incr(self, key):
        return self._result

    def incrby(self, key, amount):
        return self._result

    def decr(self, key):
        return self._result

    def decrby(self, key, amount):
        return self._result


class _PresetAsyncClient(_PresetSyncClient):
    async def incr(self, key):
        return super().incr(key)

    async def incrby(self, key, amount):
        return super().incrby(key, amount)

    async def decr(self, key):
        return super().decr(key)

    async def decrby(self, key, amount):
        return super().decrby(key, amount)


class _Worker(CounterMixin):
    """CounterMixin instance with injected preset-result clients."""

    def __init__(self, client=None, aclient=None):
        self.enabled = True
        self._client = client
        self._connected = client is not None
        self._aclient = aclient
        self._aconnected = aclient is not None
        self._broken = False
        self._pubsub_handle = None
        self.key_prefix = "test:"
        self.worker_id = "worker"
        self._handle_lock = threading.RLock()


_VALID = [(7, 7), (7.0, 7), (-3.0, -3), ("7", 7), (b"7", 7), (0, 0)]

_MALFORMED = [
    1.5,
    2.9,
    -0.5,
    float("inf"),
    float("-inf"),
    float("nan"),
    "1.5",
    None,
    [],
    {},
]


@pytest.mark.parametrize("result,expected", _VALID)
def test_sync_counter_accepts_integer_replies(result, expected) -> None:
    worker = _Worker(client=_PresetSyncClient(result))

    assert worker.incr("counter") == expected
    assert worker.incr("counter", 5) == expected
    assert worker.decr("counter") == expected
    assert worker.decr("counter", 2) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("result,expected", _VALID)
async def test_async_counter_accepts_integer_replies(result, expected) -> None:
    worker = _Worker(aclient=_PresetAsyncClient(result))

    assert await worker.aincr("counter") == expected
    assert await worker.aincr("counter", 5) == expected
    assert await worker.adecr("counter") == expected
    assert await worker.adecr("counter", 2) == expected


@pytest.mark.parametrize("result", _MALFORMED)
def test_sync_counter_rejects_malformed_replies(result) -> None:
    worker = _Worker(client=_PresetSyncClient(result))

    with pytest.raises(ValkeyOperationError):
        worker.incr("counter")
    with pytest.raises(ValkeyOperationError):
        worker.incr("counter", 5)
    with pytest.raises(ValkeyOperationError):
        worker.decr("counter")
    with pytest.raises(ValkeyOperationError):
        worker.decr("counter", 2)


@pytest.mark.asyncio
@pytest.mark.parametrize("result", _MALFORMED)
async def test_async_counter_rejects_malformed_replies(result) -> None:
    worker = _Worker(aclient=_PresetAsyncClient(result))

    with pytest.raises(ValkeyOperationError):
        await worker.aincr("counter")
    with pytest.raises(ValkeyOperationError):
        await worker.aincr("counter", 5)
    with pytest.raises(ValkeyOperationError):
        await worker.adecr("counter")
    with pytest.raises(ValkeyOperationError):
        await worker.adecr("counter", 2)
