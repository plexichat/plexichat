"""Peer-writable shared-cache JSON must be bounded before reconstruction.

The @cached decorator read Valkey entries and fed the decoded value straight
into ``reconstruct_object`` (the ``__type__`` registry) and the process-local
L1 with no shape bound; ``JSONMixin.get_json`` fed raw text straight into
``json.loads``.  Both now use a bounded, fail-closed decoder: a refused value
is a cache miss, so the wrapped authoritative function recomputes it.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json

import src.core.database.cache.bounded as bounded_mod
import src.core.database.cache.decorators as decorators
import src.core.database.valkey_client.json as vjson
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.bounded import (
    MAX_SHARED_CACHE_BYTES,
    MAX_SHARED_CACHE_DEPTH,
    MAX_SHARED_CACHE_NODES,
    MAX_SHARED_CACHE_STRING_CHARS,
    decode_cached_value,
)
from src.core.database.cache.decorators import reset_flight_state_internal


def test_oversized_raw_refused_before_parse():
    raw = json.dumps({"ok": True}) + " " * (MAX_SHARED_CACHE_BYTES + 1)
    assert decode_cached_value(raw) is None


def test_deep_and_wide_structures_refused():
    nested = {}
    node = nested
    for _ in range(MAX_SHARED_CACHE_DEPTH + 2):
        node["x"] = {}
        node = node["x"]
    assert decode_cached_value(nested) is None
    assert decode_cached_value(["x"] * (MAX_SHARED_CACHE_NODES + 1)) is None


def test_oversized_string_and_key_refused():
    assert decode_cached_value({"v": "x" * (MAX_SHARED_CACHE_STRING_CHARS + 1)}) is None
    assert decode_cached_value({"k" * 513: 1}) is None


def test_malformed_and_non_json_values_refused():
    # Genuine JSON scalars (e.g. 7) are valid cached values; malformed text,
    # invalid UTF-8 and non-JSON object graphs are not.
    for raw in ("not json", "", b"\xff", {1: "x"}, object()):
        assert decode_cached_value(raw) is None, raw


def test_valid_value_accepted():
    value = {"__type__": "x.Y", "roles": [1, 2], "flag": True}
    assert decode_cached_value(value) == value
    assert decode_cached_value(json.dumps(value)) == value


class _FakeClient:
    def __init__(self, value):
        self.initial = value
        self.store = {}
        self.gets = []
        self.sets = []

    def get_json(self, key):
        self.gets.append(key)
        return self.store.get(key, self.initial)

    def set_json(self, key, value, ttl=None):
        self.sets.append(key)
        self.store[key] = value


def _install(monkeypatch, value):
    _mem_cache.clear()
    reset_flight_state_internal()
    client = _FakeClient(value)
    monkeypatch.setattr(decorators, "get_client", lambda: client)
    monkeypatch.setattr(decorators, "is_available", lambda: True)
    return client


def test_poisoned_shared_value_recomputes_authoritatively(monkeypatch):
    poisoned = {"roles": ["x"] * (MAX_SHARED_CACHE_NODES + 1)}
    client = _install(monkeypatch, poisoned)
    calls = []

    @decorators.cached(ttl=60, prefix="scale50_member_snapshot")
    def _resolve(user_id):
        calls.append(user_id)
        return {"roles": [42], "source": "db"}

    assert _resolve(7) == {"roles": [42], "source": "db"}
    assert calls == [7]
    assert len(client.gets) == 1
    # The authoritative result -- never the poisoned peer value -- is what the
    # decorator writes back, so the next shared read is served without recompute.
    assert _resolve(7) == {"roles": [42], "source": "db"}
    assert calls == [7]
    assert len(client.gets) == 2
    assert client.store and client.store[next(iter(client.store))]["source"] == "db"


def test_valid_shared_value_served_without_recompute(monkeypatch):
    client = _install(monkeypatch, {"roles": [9], "source": "peer"})
    calls = []

    @decorators.cached(ttl=60, prefix="scale50_valid_snapshot")
    def _resolve(user_id):
        calls.append(user_id)
        return {"roles": [0], "source": "db"}

    assert _resolve(3) == {"roles": [9], "source": "peer"}
    assert calls == []
    assert len(client.gets) == 1


def test_get_json_refuses_oversized_raw_before_parse():
    class _Raw:
        def __init__(self, raw):
            self.raw = raw

        def get(self, key):
            return self.raw

    client = vjson.JSONMixin.__new__(vjson.JSONMixin)
    client.get = _Raw("x" * (MAX_SHARED_CACHE_BYTES + 1)).get
    try:
        client.get_json("scale50:oversized")
    except vjson.ValkeyOperationError:
        pass
    else:
        raise AssertionError("oversized raw must be refused by get_json")
