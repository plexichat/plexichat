"""SCALE-104: a large caller-supplied member list must not become one oversized SADD.

The low-level SADD primitive used to place the caller's whole member list in a
single command; a fan-out over thousands of members could exceed the broker's
command size limit. These tests pin the bounded chunk size and the
full-retry-on-any-chunk-failure contract using an in-process fake client
only: no real Valkey, no sleeps.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient, ValkeyOperationError

_CHUNK = 500  # mirrors _MAX_SADD_MEMBERS in valkey_client/set.py
_KEY = "pc:s"


class _SaddFake:
    """GLIDE-like in-process handle that records every SADD member list."""

    def __init__(self, fail_on_calls=()):
        self.members = set()
        self.fail_on_calls = set(fail_on_calls)
        self.sadd_calls = []

    def sadd(self, key, members):
        members = list(members)
        assert key == _KEY
        self.sadd_calls.append(members)
        if len(self.sadd_calls) in self.fail_on_calls:
            raise RuntimeError("broker rejected oversized command")
        added = 0
        for member in members:
            if member not in self.members:
                self.members.add(member)
                added += 1
        return added


class _AsyncSaddFake(_SaddFake):
    async def sadd(self, key, members):
        return super().sadd(key, members)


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


def test_large_sadd_is_split_into_bounded_chunks():
    n = 1201
    handle = _SaddFake()
    client = _sync_client(handle)

    count = client.sadd("s", *[f"m:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.sadd_calls] == [_CHUNK, _CHUNK, 201]
    assert all(len(call) <= _CHUNK for call in handle.sadd_calls)
    assert len(handle.members) == n


def test_any_chunk_failure_retries_the_full_member_list():
    n = 1100
    handle = _SaddFake(fail_on_calls={2})
    client = _sync_client(handle)

    count = client.sadd("s", *[f"m:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.sadd_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        100,
    ]
    retried = [m for call in handle.sadd_calls[2:] for m in call]
    assert retried == [f"m:{i}".encode() for i in range(n)]
    assert len(handle.members) == n


def test_second_failure_never_returns_a_partial_count():
    n = 1100
    handle = _SaddFake(fail_on_calls={2, 4})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.sadd("s", *[f"m:{i}" for i in range(n)])
    assert len(handle.sadd_calls) == 4


@pytest.mark.asyncio
async def test_async_sadd_bounds_chunks_and_retries_in_full():
    n = 1001
    handle = _AsyncSaddFake(fail_on_calls={2})
    client = _async_client(handle)

    count = await client.asadd("s", *[f"m:{i}" for i in range(n)])

    assert count == n
    assert [len(call) for call in handle.sadd_calls] == [
        _CHUNK,
        _CHUNK,
        _CHUNK,
        _CHUNK,
        1,
    ]
    retried = [m for call in handle.sadd_calls[2:] for m in call]
    assert retried == [f"m:{i}".encode() for i in range(n)]


def test_small_sadd_keeps_one_round_trip_and_fail_closed():
    handle = _SaddFake(fail_on_calls={1})
    client = _sync_client(handle)

    with pytest.raises(ValkeyOperationError):
        client.sadd("s", "a", "b")
    assert len(handle.sadd_calls) == 1


def test_small_sadd_returns_count_in_one_round_trip():
    handle = _SaddFake()
    client = _sync_client(handle)

    assert client.sadd("s", "a", "b") == 2
    assert handle.sadd_calls == [[b"a", b"b"]]


def test_empty_sadd_issues_no_round_trip():
    handle = _SaddFake()
    client = _sync_client(handle)

    assert client.sadd("s") == 0
    assert handle.sadd_calls == []
