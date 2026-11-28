"""PERF-144: one shared Valkey JSON blob is deserialized once per read.

get_json/aget_json/mget_json used to run json.loads twice on the same raw
text: once in decode_bounded_json (whose decoded value is returned) and once
in decode_cached_value (whose result was only a validity gate). The cached
decoder now validates the already-decoded object, so a request pays one full
parse. Scalar/call-count assertions only; no timing or sleeps.
"""

import json

import pytest

from src.core.database.valkey_client import ValkeyClient

_PREFIX = "pc:"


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


def _count_loads(monkeypatch):
    calls = []
    real = json.loads

    def counted(s, *a, **k):
        calls.append(s)
        return real(s, *a, **k)

    monkeypatch.setattr(json, "loads", counted)
    return calls


def test_get_json_parses_blob_once(monkeypatch):
    client = _client({_PREFIX + "ok": '{"tokens": 5, "roles": [1, 2]}'})
    calls = _count_loads(monkeypatch)
    assert client.get_json("ok") == {"tokens": 5, "roles": [1, 2]}
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_aget_json_parses_blob_once(monkeypatch):
    client = _client({_PREFIX + "ok": '{"tokens": 5, "roles": [1, 2]}'})
    calls = _count_loads(monkeypatch)
    assert await client.aget_json("ok") == {"tokens": 5, "roles": [1, 2]}
    assert len(calls) == 1


def test_mget_json_parses_each_blob_once(monkeypatch):
    client = _client(
        {
            _PREFIX + "a": '{"id": 1}',
            _PREFIX + "b": '{"id": 2}',
        }
    )
    calls = _count_loads(monkeypatch)
    assert client.mget_json(["a", "b", "missing"]) == {
        "a": {"id": 1},
        "b": {"id": 2},
    }
    assert len(calls) == 2
