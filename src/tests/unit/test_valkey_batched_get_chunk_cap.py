"""SCALE-95: a large caller-supplied key list must not build one oversized MGET.

The bulk string-read primitive used to put the caller's entire key list into a
single MGET command. A cross-worker hydration over thousands of ids could
therefore exceed the broker's command size limit. These tests pin the bounded
chunk size and the full-fallback-on-partial-failure contract using an
in-process fake client only: no real Valkey, no sleeps.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient

_CHUNK = 500  # mirrors _MAX_MGET_KEYS in valkey_client/basic.py


class _ChunkingFake:
    """Small GLIDE-like handle that records every command's key list."""

    def __init__(self, data, fail_on_call=None):
        self.data = dict(data)
        self.fail_on_call = fail_on_call
        self.mget_calls = []
        self.get_calls = []

    def mget(self, keys):
        self.mget_calls.append(list(keys))
        if self.fail_on_call == len(self.mget_calls):
            raise RuntimeError("broker rejected oversized command")
        return [self.data.get(key) for key in keys]

    def get(self, key):
        self.get_calls.append(key)
        return self.data.get(key)


class _AsyncChunkingFake(_ChunkingFake):
    async def mget(self, keys):
        return super().mget(keys)

    async def get(self, key):
        return super().get(key)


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


def test_large_mget_is_split_into_bounded_chunks():
    ids = list(range(1201))
    handle = _ChunkingFake({f"pc:k:{i}": str(i).encode() for i in ids})
    client = _sync_client(handle)

    values = client.mget([f"k:{i}" for i in ids])

    assert values == [str(i) for i in ids]
    assert [len(call) for call in handle.mget_calls] == [_CHUNK, _CHUNK, 201]
    assert all(len(call) <= _CHUNK for call in handle.mget_calls)
    assert handle.get_calls == []


def test_partial_chunk_failure_falls_back_to_every_key():
    ids = list(range(1100))
    handle = _ChunkingFake(
        {f"pc:k:{i}": str(i).encode() for i in ids}, fail_on_call=2
    )
    client = _sync_client(handle)

    values = client.mget([f"k:{i}" for i in ids])

    # Values are complete and correctly aligned even though chunk 2 failed.
    assert values == [str(i) for i in ids]
    assert len(handle.mget_calls) == 2  # stopped at the failing chunk
    # Full fallback: ALL keys are re-read, not just the ones in chunk 2.
    assert handle.get_calls == [f"pc:k:{i}" for i in ids]


@pytest.mark.asyncio
async def test_async_mget_bounds_chunks_and_falls_back_in_full():
    ids = list(range(1001))
    handle = _AsyncChunkingFake(
        {f"pc:k:{i}": str(i).encode() for i in ids}, fail_on_call=2
    )
    client = _async_client(handle)

    values = await client.amget([f"k:{i}" for i in ids])

    assert values == [str(i) for i in ids]
    assert [len(call) for call in handle.mget_calls] == [_CHUNK, _CHUNK]
    assert handle.get_calls == [f"pc:k:{i}" for i in ids]


def test_small_mget_keeps_single_round_trip_and_fail_closed():
    handle = _ChunkingFake({"pc:a": b"1"}, fail_on_call=1)
    client = _sync_client(handle)

    from src.core.database.valkey_client import ValkeyOperationError

    with pytest.raises(ValkeyOperationError):
        client.mget(["a", "b"])
    assert len(handle.mget_calls) == 1
    assert handle.get_calls == []  # no silent fallback on a single chunk
