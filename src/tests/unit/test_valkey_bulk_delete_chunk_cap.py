"""SCALE-102: a large caller-supplied key list must not become one oversized DEL.

The multi-key DEL primitive used to place the caller's whole key list in a
single command; a fan-out over thousands of keys could exceed the broker's
command size limit. These tests pin the bounded chunk size and the
full-retry-on-any-chunk-failure contract using an in-process fake client
only: no real Valkey, no sleeps.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient, ValkeyOperationError

_CHUNK = 500  # mirrors _MAX_DELETE_KEYS in valkey_client/basic.py


class _DeleteFake:
    """GLIDE-like in-process handle that records every DEL key list."""

    def __init__(self, keys, fail_on_calls=()):
        self.data = {key: b"v" for key in keys}
        self.fail_on_calls = set(fail_on_calls)
        self.delete_calls = []

    def delete(self, keys):
        keys = list(keys)
        self.delete_calls.append(keys)
        if len(self.delete_calls) in self.fail_on_calls:
            raise RuntimeError("broker rejected oversized command")
        removed = 0
        for key in keys:
            if key in self.data:
                del self.data[key]
                removed += 1
        return removed


class _AsyncDeleteFake(_DeleteFake):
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
    return client


def _async_client(handle):
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client._connected = False
    client._client = None
    client._aclient = handle
    client._aconnected = True
    client.key_prefix = "pc:"
    return client


def test_large_delete_is_split_into_bounded_chunks():
    n = 1201
    handle = _DeleteFake([f"pc:k:{i}" for i in range(n)])
    client = _sync_client(handle)

    count = client.delete(*[f"k:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.delete_calls] == [_CHUNK, _CHUNK, 201]
    assert all(len(call) <= _CHUNK for call in handle.delete_calls)
    assert len(handle.data) == 0


def test_any_chunk_failure_retries_the_full_key_set():
    n = 1100
    handle = _DeleteFake([f"pc:k:{i}" for i in range(n)], fail_on_calls={2})
    client = _sync_client(handle)

    count = client.delete(*[f"k:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.delete_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        100,
    ]
    retried = [key for call in handle.delete_calls[2:] for key in call]
    assert retried == [f"pc:k:{i}" for i in range(n)]
    assert len(handle.data) == 0


def test_second_failure_never_returns_a_partial_count():
    n = 1100
    handle = _DeleteFake([f"pc:k:{i}" for i in range(n)], fail_on_calls={2, 4})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.delete(*[f"k:{i}" for i in range(n)])
    assert len(handle.delete_calls) == 4


@pytest.mark.asyncio
async def test_async_delete_bounds_chunks_and_retries_in_full():
    n = 1001
    handle = _AsyncDeleteFake([f"pc:k:{i}" for i in range(n)], fail_on_calls={2})
    client = _async_client(handle)

    count = await client.adelete(*[f"k:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.delete_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        1,
    ]
    retried = [key for call in handle.delete_calls[2:] for key in call]
    assert retried == [f"pc:k:{i}" for i in range(n)]


def test_small_delete_keeps_one_round_trip_and_fail_closed():
    handle = _DeleteFake(["pc:a", "pc:b"], fail_on_calls={1})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.delete("a", "b")
    assert len(handle.delete_calls) == 1


def test_small_delete_returns_count_in_one_round_trip():
    handle = _DeleteFake(["pc:a", "pc:b"])
    client = _sync_client(handle)

    assert client.delete("a", "b") == 2
    assert handle.delete_calls == [["pc:a", "pc:b"]]


def test_empty_delete_issues_no_round_trip():
    handle = _DeleteFake([])
    client = _sync_client(handle)

    assert client.delete() == 0
    assert handle.delete_calls == []
