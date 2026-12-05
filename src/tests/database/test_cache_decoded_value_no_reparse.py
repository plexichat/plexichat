"""Shared-cache values are decoded once, at the boundary.

``get_json``/``mget_json`` hand back the canonical object after a single
``json.loads``.  The higher-level cache consumers must only re-validate that
object's shape: feeding a decoded ``str`` back into ``decode_cached_value``
parses it a second time, rejecting every valid cached string fleet-wide (and
turning numeric-looking strings into numbers).

In-process stubs only: no real Valkey, no sleeps, scalar/call-count assertions.
"""

import json

import src.core.database.cache.decorators as decorators
import src.core.database.cache.operations as ops
from src.core.database.cache.base import mem_cache_delete
from src.core.database.cache.decorators import (
    MAX_CACHED_VALUE_DEPTH,
    MAX_CACHED_VALUE_STRING_CHARS,
)


def _deep(depth):
    value = {"leaf": True}
    for _ in range(depth):
        value = {"n": value}
    return value


class _DecodedClient:
    """Boundary reader: returns already-decoded values, no raw ``get``."""

    def __init__(self, values):
        self.values = dict(values)

    def get_json(self, key):
        return self.values.get(key)

    def mget_json(self, keys):
        return {k: self.values[k] for k in keys if k in self.values}


class _RawClient(_DecodedClient):
    """Low-level reader: raw JSON text via ``get``."""

    def __init__(self, wire):
        super().__init__({})
        self.wire = dict(wire)

    def get(self, key):
        return self.wire.get(key)

    def get_json(self, key):
        value = self.wire.get(key)
        return json.loads(value) if value is not None else None

    def mget_json(self, keys):
        return {k: json.loads(self.wire[k]) for k in keys if k in self.wire}


def _wire(monkeypatch, fake):
    monkeypatch.setattr(ops, "get_client", lambda: fake)
    monkeypatch.setattr(ops, "is_available", lambda: True)
    monkeypatch.setattr(decorators, "get_client", lambda: fake)
    monkeypatch.setattr(decorators, "is_available", lambda: True)


def _count_loads(monkeypatch):
    calls = []
    real = json.loads

    def counted(text, *a, **k):
        calls.append(text)
        return real(text, *a, **k)

    monkeypatch.setattr(json, "loads", counted)
    return calls


def test_decoded_strings_are_data_not_json_text_in_bulk(monkeypatch):
    fake = _DecodedClient({"s168:str": "hello", "s168:num": "42"})
    _wire(monkeypatch, fake)
    calls = _count_loads(monkeypatch)

    out = ops.cache_get_many(["s168:str", "s168:num"])

    assert out == {"s168:str": "hello", "s168:num": "42"}
    assert isinstance(out["s168:num"], str)
    assert calls == []


def test_decoded_string_via_get_json_is_not_reparsed(monkeypatch):
    key = "s168:single"
    mem_cache_delete(key)
    _wire(monkeypatch, _DecodedClient({key: "hello"}))
    calls = _count_loads(monkeypatch)
    try:
        assert ops.cache_get(key) == "hello"
        assert calls == []
    finally:
        mem_cache_delete(key)


def test_shared_read_of_decoded_string_is_not_reparsed(monkeypatch):
    key = "s168:shared"
    fake = _DecodedClient({key: "hello"})
    monkeypatch.setattr(decorators, "get_client", lambda: fake)
    monkeypatch.setattr(decorators, "is_available", lambda: True)
    calls = _count_loads(monkeypatch)

    assert decorators._shared_read(key) == (True, "hello")
    assert calls == []


def test_raw_text_is_still_parsed_exactly_once(monkeypatch):
    key = "s168:raw"
    mem_cache_delete(key)
    fake = _RawClient({key: json.dumps("hello")})
    _wire(monkeypatch, fake)
    calls = _count_loads(monkeypatch)
    try:
        assert ops.cache_get(key) == "hello"
        assert len(calls) == 1
    finally:
        mem_cache_delete(key)


def test_decoded_values_still_fail_closed_on_bounds(monkeypatch):
    poisoned = {
        "s168:big": "z" * (MAX_CACHED_VALUE_STRING_CHARS + 1),
        "s168:deep": _deep(MAX_CACHED_VALUE_DEPTH + 2),
        "s168:nan": float("nan"),
        "s168:obj": object(),
    }
    _wire(monkeypatch, _DecodedClient(poisoned))
    before = ops.get_cache_stats()["errors"]

    assert ops.cache_get_many(list(poisoned)) == {}
    assert ops.get_cache_stats()["errors"] - before >= len(poisoned)
