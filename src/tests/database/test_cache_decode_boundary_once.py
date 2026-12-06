"""Decode the shared-cache blob once, at the cache boundary.

``decode_bounded_json`` already turns the peer-writable Valkey text into the
canonical object.  The cache-side check must *validate that object*, not parse
it again: re-parsing a decoded ``str`` rejects every valid cached string value
(a fail-closed read of valid data on every worker), and re-parses strings whose
text happens to be JSON into a different shape.

In-process stubs only: no real Valkey, no sleeps, scalar/call-count assertions.
"""

import json

import pytest

from src.core.database.cache.bounded import (
    MAX_SHARED_CACHE_BYTES,
    MAX_SHARED_CACHE_DEPTH,
    decode_cached_value,
    validate_cached_value,
)
from src.core.database.valkey_client import ValkeyClient

_PREFIX = "pc:"


def _deep(depth):
    value = {"leaf": True}
    for _ in range(depth):
        value = {"n": value}
    return value


class _Handle:
    def __init__(self, data):
        self.data = dict(data)

    def get(self, key):
        return self.data.get(key)

    def mget(self, keys):
        return [self.data.get(k) for k in keys]


class _AsyncHandle(_Handle):
    async def get(self, key):
        return self.data.get(key)

    async def mget(self, keys):
        return [self.data.get(k) for k in keys]


def _client(data):
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client._connected = True
    client._client = _Handle(data)
    client._aclient = _AsyncHandle(data)
    client._aconnected = True
    client.key_prefix = _PREFIX
    return client


def test_decoded_string_is_data_not_json_text():
    assert validate_cached_value("hello") == "hello"
    assert validate_cached_value("") == ""
    assert decode_cached_value(json.dumps("hello")) == "hello"


def test_validator_keeps_fail_closed_bounds_on_decoded_objects():
    assert validate_cached_value({"ok": True}) == {"ok": True}
    assert validate_cached_value(["x", 1, None]) == ["x", 1, None]
    assert validate_cached_value(_deep(MAX_SHARED_CACHE_DEPTH + 2)) is None
    assert validate_cached_value({1: "x"}) is None
    assert validate_cached_value({"v": "z" * (MAX_SHARED_CACHE_BYTES + 1)}) is None
    assert validate_cached_value(object()) is None


def test_get_json_serves_valid_string_value():
    client = _client({_PREFIX + "s": json.dumps("hello")})
    assert client.get_json("s") == "hello"


@pytest.mark.asyncio
async def test_aget_json_serves_valid_string_value():
    client = _client({_PREFIX + "s": json.dumps("hello")})
    assert await client.aget_json("s") == "hello"


def test_mget_json_serves_valid_string_value():
    client = _client({_PREFIX + "s": json.dumps("hello"), _PREFIX + "n": "42"})
    assert client.mget_json(["s", "n", "missing"]) == {"s": "hello", "n": 42}


def test_get_json_still_refuses_oversized_and_malformed():
    # The bounded reader fails closed as a cache miss (see
    # test_valkey_bounded_json_decode.py): a poisoned peer value is refused,
    # but it does not raise into every caller that reads that key.
    oversized = _client(
        {_PREFIX + "big": json.dumps({"blob": "z" * (MAX_SHARED_CACHE_BYTES + 1)})}
    )
    assert oversized.get_json("big") is None
    malformed = _client({_PREFIX + "bad": "not json"})
    assert malformed.get_json("bad") is None


def test_get_json_parses_blob_once(monkeypatch):
    calls = []
    real = json.loads

    def counted(s, *a, **k):
        calls.append(s)
        return real(s, *a, **k)

    monkeypatch.setattr(json, "loads", counted)
    client = _client({_PREFIX + "s": json.dumps("hello")})
    assert client.get_json("s") == "hello"
    assert len(calls) == 1
