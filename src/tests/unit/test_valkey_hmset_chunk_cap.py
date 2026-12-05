"""SCALE-112: a large caller-supplied field mapping must not become one oversized HSET.

The low-level HMSET primitive used to place the caller's whole field->value
mapping in a single HSET command; a fan-out over thousands of fields could
exceed the broker's command size limit. These tests pin the bounded chunk size
and the full-retry-on-any-chunk-failure contract using an in-process fake
client only: no real Valkey, no sleeps.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient, ValkeyOperationError

_CHUNK = 500  # mirrors _MAX_HSET_FIELDS in valkey_client/hash.py
_KEY = "pc:h"


class _HsetFake:
    """GLIDE-like in-process handle that records every HSET field mapping."""

    def __init__(self, fail_on_calls=()):
        self.fields = {}
        self.fail_on_calls = set(fail_on_calls)
        self.hset_calls = []

    def hset(self, key, mapping):
        mapping = dict(mapping)
        assert key == _KEY
        self.hset_calls.append(mapping)
        if len(self.hset_calls) in self.fail_on_calls:
            raise RuntimeError("broker rejected oversized command")
        self.fields.update(mapping)
        return len(mapping)


class _AsyncHsetFake(_HsetFake):
    async def hset(self, key, mapping):
        return super().hset(key, mapping)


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


def _mapping(n):
    return {f"f:{i}": f"v:{i}" for i in range(n)}


def _encoded(mapping):
    return {k: v.encode() for k, v in mapping.items()}


def _flatten(calls):
    return {k: v for call in calls for k, v in call.items()}


def test_large_hmset_is_split_into_bounded_chunks():
    mapping = _mapping(1201)
    handle = _HsetFake()
    client = _sync_client(handle)

    assert client.hmset("h", mapping) is True
    assert [len(call) for call in handle.hset_calls] == [_CHUNK, _CHUNK, 201]
    assert all(len(call) <= _CHUNK for call in handle.hset_calls)
    assert handle.fields == _encoded(mapping)


def test_any_chunk_failure_retries_the_full_mapping():
    mapping = _mapping(1100)
    handle = _HsetFake(fail_on_calls={2})
    client = _sync_client(handle)

    assert client.hmset("h", mapping) is True
    assert [len(call) for call in handle.hset_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        100,
    ]
    retried = _flatten(handle.hset_calls[2:])
    assert retried == _encoded(mapping)
    assert handle.fields == _encoded(mapping)


def test_second_failure_never_returns_partial_success():
    mapping = _mapping(1100)
    handle = _HsetFake(fail_on_calls={2, 4})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.hmset("h", mapping)
    assert len(handle.hset_calls) == 4
    assert handle.fields != _encoded(mapping)


@pytest.mark.asyncio
async def test_async_hmset_bounds_chunks_and_retries_in_full():
    mapping = _mapping(1001)
    handle = _AsyncHsetFake(fail_on_calls={2})
    client = _async_client(handle)

    assert await client.ahmset("h", mapping) is True
    assert [len(call) for call in handle.hset_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        1,
    ]
    assert _flatten(handle.hset_calls[2:]) == _encoded(mapping)
    assert handle.fields == _encoded(mapping)


def test_small_hmset_keeps_one_round_trip_and_fail_closed():
    handle = _HsetFake(fail_on_calls={1})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.hmset("h", {"a": "v1", "b": "v2"})
    assert len(handle.hset_calls) == 1


def test_small_hmset_returns_success_in_one_round_trip():
    handle = _HsetFake()
    client = _sync_client(handle)

    assert client.hmset("h", {"a": "v1", "b": "v2"}) is True
    assert handle.hset_calls == [{"a": b"v1", "b": b"v2"}]


def test_empty_hmset_preserves_single_round_trip():
    handle = _HsetFake()
    client = _sync_client(handle)

    assert client.hmset("h", {}) is True
    assert handle.hset_calls == [{}]
