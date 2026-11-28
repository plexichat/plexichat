"""flush_prefix must bound its DEL fan-out and never report a partial flush.

A prefix flush hands the whole SCAN result to one DEL. With a large keyspace
that command can exceed the shared broker's size limit. These tests pin the
bounded chunk size, the single-round-trip fast path for small key sets, and the
full-retry-on-any-chunk-failure contract using an in-process fake GLIDE handle
(no live Valkey, no sleeps).
"""

import threading

import pytest

from src.core.database.valkey_client import ValkeyClient, ValkeyOperationError

_CHUNK = 500  # mirrors _MAX_FLUSH_DELETE_KEYS in valkey_client/admin.py


class FakeScanDeleteHandle:
    """In-process GLIDE-like handle: one SCAN shot, chunk-observing DEL."""

    def __init__(self, keys, fail_calls=()):
        self.live = list(keys)
        self.fail_calls = set(fail_calls)
        self.del_sizes = []
        self.scan_calls = 0

    def scan(self, cursor, match=None, count=100):
        self.scan_calls += 1
        if cursor in (b"0", "0"):
            return (b"0", [k.encode() for k in self.live])
        return (b"0", [])

    def delete(self, keys):
        idx = len(self.del_sizes) + 1
        self.del_sizes.append(len(keys))
        if idx in self.fail_calls:
            raise RuntimeError("connection reset")
        removed = 0
        for key in keys:
            name = key.decode() if isinstance(key, bytes) else key
            if name in self.live:
                self.live.remove(name)
                removed += 1
        return removed


class FakeScanDeleteAsyncHandle(FakeScanDeleteHandle):
    async def scan(self, cursor, match=None, count=100):
        return super().scan(cursor, match=match, count=count)

    async def delete(self, keys):
        return super().delete(keys)


def _sync_client(handle):
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client._connected = True
    client._client = handle
    client._aclient = None
    client._aconnected = False
    client.key_prefix = "pc:"
    client._handle_lock = threading.RLock()
    return client


def _async_client(handle):
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client._connected = False
    client._client = None
    client._aclient = handle
    client._aconnected = True
    client.key_prefix = "pc:"
    client._handle_lock = threading.RLock()
    return client


def test_small_flush_prefix_is_one_round_trip():
    handle = FakeScanDeleteHandle(["pc:a", "pc:b"])
    assert _sync_client(handle).flush_prefix() == 2
    assert handle.del_sizes == [2]
    assert handle.live == []


def test_empty_flush_prefix_is_no_delete_round_trip():
    handle = FakeScanDeleteHandle([])
    assert _sync_client(handle).flush_prefix() == 0
    assert handle.del_sizes == []


def test_large_flush_prefix_is_split_into_bounded_chunks():
    total = _CHUNK + 5
    handle = FakeScanDeleteHandle([f"pc:k{i}" for i in range(total)])
    assert _sync_client(handle).flush_prefix() == total
    assert handle.del_sizes == [_CHUNK, 5]
    assert max(handle.del_sizes) <= _CHUNK
    assert handle.live == []


def test_any_chunk_failure_retries_full_key_set():
    total = 2 * _CHUNK + 3
    handle = FakeScanDeleteHandle([f"pc:k{i}" for i in range(total)], fail_calls={2})
    assert _sync_client(handle).flush_prefix() == total
    assert handle.del_sizes == [_CHUNK, _CHUNK, _CHUNK, _CHUNK, 3]
    assert handle.live == []


def test_never_returns_partial_count_when_full_retry_also_fails():
    handle = FakeScanDeleteHandle(
        [f"pc:k{i}" for i in range(2 * _CHUNK)], fail_calls={1, 3}
    )
    with pytest.raises(ValkeyOperationError):
        _sync_client(handle).flush_prefix()


@pytest.mark.asyncio
async def test_async_flush_prefix_bounds_chunks_and_retries_in_full():
    total = 2 * _CHUNK + 1
    handle = FakeScanDeleteAsyncHandle(
        [f"pc:k{i}" for i in range(total)], fail_calls={2}
    )
    assert await _async_client(handle).aflush_prefix() == total
    assert handle.del_sizes == [_CHUNK, _CHUNK, _CHUNK, _CHUNK, 1]
    assert handle.live == []
