"""SCALE-110: a large caller-supplied field list must not become one oversized HDEL.

The low-level HDEL primitive used to place the caller's whole field list in a
single command; a fan-out over thousands of fields could exceed the broker's
command size limit. These tests pin the bounded chunk size and the
full-retry-on-any-chunk-failure contract using an in-process fake client
only: no real Valkey, no sleeps.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient, ValkeyOperationError

_CHUNK = 500  # mirrors _MAX_HDEL_FIELDS in valkey_client/hash.py
_KEY = "pc:h"


class _HdelFake:
    """GLIDE-like in-process handle that records every HDEL field list."""

    def __init__(self, fields=(), fail_on_calls=()):
        self.fields = set(fields)
        self.fail_on_calls = set(fail_on_calls)
        self.hdel_calls = []

    def hdel(self, key, fields):
        fields = list(fields)
        assert key == _KEY
        self.hdel_calls.append(fields)
        if len(self.hdel_calls) in self.fail_on_calls:
            raise RuntimeError("broker rejected oversized command")
        removed = 0
        for field in fields:
            if field in self.fields:
                self.fields.remove(field)
                removed += 1
        return removed


class _AsyncHdelFake(_HdelFake):
    async def hdel(self, key, fields):
        return super().hdel(key, fields)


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


def test_large_hdel_is_split_into_bounded_chunks():
    n = 1201
    handle = _HdelFake([f"f:{i}" for i in range(n)])
    client = _sync_client(handle)

    count = client.hdel("h", *[f"f:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.hdel_calls] == [_CHUNK, _CHUNK, 201]
    assert all(len(call) <= _CHUNK for call in handle.hdel_calls)
    assert handle.fields == set()


def test_any_chunk_failure_retries_the_full_field_list():
    n = 1100
    handle = _HdelFake([f"f:{i}" for i in range(n)], fail_on_calls={2})
    client = _sync_client(handle)

    count = client.hdel("h", *[f"f:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.hdel_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        100,
    ]
    retried = [field for call in handle.hdel_calls[2:] for field in call]
    assert retried == [f"f:{i}" for i in range(n)]
    assert handle.fields == set()


def test_second_failure_never_returns_a_partial_count():
    n = 1100
    handle = _HdelFake([f"f:{i}" for i in range(n)], fail_on_calls={2, 4})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.hdel("h", *[f"f:{i}" for i in range(n)])
    assert len(handle.hdel_calls) == 4


@pytest.mark.asyncio
async def test_async_hdel_bounds_chunks_and_retries_in_full():
    n = 1001
    handle = _AsyncHdelFake([f"f:{i}" for i in range(n)], fail_on_calls={2})
    client = _async_client(handle)

    count = await client.ahdel("h", *[f"f:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.hdel_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        1,
    ]
    retried = [field for call in handle.hdel_calls[2:] for field in call]
    assert retried == [f"f:{i}" for i in range(n)]
    assert handle.fields == set()


def test_small_hdel_keeps_one_round_trip_and_fail_closed():
    handle = _HdelFake(["a", "b"], fail_on_calls={1})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.hdel("h", "a", "b")
    assert len(handle.hdel_calls) == 1


def test_small_hdel_returns_count_in_one_round_trip():
    handle = _HdelFake(["a", "b"])
    client = _sync_client(handle)

    assert client.hdel("h", "a", "b") == 2
    assert handle.hdel_calls == [["a", "b"]]


def test_empty_hdel_issues_no_round_trip():
    handle = _HdelFake([])
    client = _sync_client(handle)

    assert client.hdel("h") == 0
    assert handle.hdel_calls == []
