"""Regression: the shared Valkey JSON WRITE side is bounded and fail-closed.

``set_json``/``aset_json`` used to serialize any caller- or peer-controlled
value and publish it to the shared tier with no ceiling, while every reader
enforces a 1 MiB bound. One worker could write a huge blob that all siblings
then had to fetch and reject. The serializer now refuses to publish a value
whose compact JSON exceeds that byte ceiling, and the shared SET is never
issued. Normal in-bounds writes are unchanged.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient
from src.core.database.valkey_client.base import ValkeyOperationError
from src.core.database.valkey_client.bounded_json import MAX_SHARED_JSON_BYTES


def _client():
    """In-process stub: capture shared SET calls, no broker and no sleeps."""
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client.writes = {}

    def _set(key, value, ttl=None):
        client.writes[(key, ttl)] = value
        return True

    async def _aset(key, value, ttl=None):
        client.writes[(key, ttl)] = value
        return True

    client.set = _set
    client.aset = _aset
    return client


def test_set_json_refuses_oversized_value_before_shared_write():
    client = _client()
    huge = "x" * (MAX_SHARED_JSON_BYTES + 2)
    with pytest.raises(ValkeyOperationError):
        client.set_json("big", huge)
    assert client.writes == {}


def test_set_json_accepts_normal_value():
    client = _client()
    assert client.set_json("ok", {"tokens": 5}, ttl=60) is True
    assert list(client.writes.values()) == ['{"tokens":5}']


@pytest.mark.asyncio
async def test_aset_json_refuses_oversized_value():
    client = _client()
    half = MAX_SHARED_JSON_BYTES // 2 + 8
    huge = ["x" * half, "y" * half]
    with pytest.raises(ValkeyOperationError):
        await client.aset_json("big", huge)
    assert client.writes == {}
