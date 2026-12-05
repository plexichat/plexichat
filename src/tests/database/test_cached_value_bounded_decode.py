"""Bounded decode of the process-local L1 behind the shared ``@cached`` tier.

A sibling worker can write an arbitrary JSON document under any shared cache
key.  The read path must refuse oversized/deep values before installing them
into this worker's L1 or handing them to ``reconstruct_object``; a violation
is a miss and the authoritative loader recomputes.  All clients here are
in-process fakes -- no Valkey, no sleeps.
"""

import json

import src.core.database.cache.decorators as dec
from src.core.database.cache import base as cache_base
from src.core.database.cache.serialization import generate_cache_key

from src.core.database.cache.decorators import (
    MAX_CACHED_VALUE_BYTES,
    MAX_CACHED_VALUE_DEPTH,
    decode_cached_value,
)


def _deep(depth):
    value = {"leaf": True}
    for _ in range(depth):
        value = {"n": value}
    return value


class FakeClient:
    def __init__(self, raw):
        self.raw = raw
        self.written = []

    def get(self, key):
        return self.raw

    def set_json(self, key, value, ttl=None):
        self.written.append((key, value))
        return True


def test_decoder_accepts_normal_payload():
    payload = {"user_id": 42, "roles": ["a", "b"], "nested": {"ok": True}}
    assert decode_cached_value(payload) == payload
    assert decode_cached_value(json.dumps(payload)) == payload


def test_decoder_rejects_oversized_raw_text_before_parse():
    oversized = "x" * (MAX_CACHED_VALUE_BYTES + 1)
    assert decode_cached_value(oversized) is None
    assert decode_cached_value(oversized.encode("utf-8")) is None


def test_decoder_rejects_deep_nesting_and_wide_maps():
    assert decode_cached_value(_deep(MAX_CACHED_VALUE_DEPTH + 4)) is None
    assert decode_cached_value({str(i): i for i in range(4096)}) is None
    assert decode_cached_value({"blob": "z" * (600 * 1024)}) is None
    assert decode_cached_value({"bad": float("nan")}) is None


def test_poisoned_shared_value_recomputes_and_not_installed(monkeypatch):
    poison = json.dumps(_deep(MAX_CACHED_VALUE_DEPTH + 4))
    fake = FakeClient(poison)
    monkeypatch.setattr(dec, "get_client", lambda: fake)
    monkeypatch.setattr(dec, "is_available", lambda: True)

    calls = []

    def loader(tag):
        calls.append(tag)
        return {"ok": True, "tag": tag}

    fn = dec.cached(ttl=60, prefix="scale72poison")(loader)
    key = generate_cache_key("scale72poison", "recover-1")
    cache_base.mem_cache_delete(key)
    try:
        result = fn("recover-1")
        assert result == {"ok": True, "tag": "recover-1"}
        assert calls == ["recover-1"]
        local = cache_base.mem_cache_get(key)
        assert local == {"ok": True, "tag": "recover-1"}
        assert fake.written and fake.written[0][1] == local
    finally:
        cache_base.mem_cache_delete(key)


def test_valid_shared_value_still_hits_without_recompute(monkeypatch):
    peer_value = {"ok": True, "tag": "from-peer"}
    fake = FakeClient(json.dumps(peer_value))
    monkeypatch.setattr(dec, "get_client", lambda: fake)
    monkeypatch.setattr(dec, "is_available", lambda: True)

    calls = []

    def loader(tag):
        calls.append(tag)
        return {"ok": False, "tag": "local"}

    fn = dec.cached(ttl=60, prefix="scale72valid")(loader)
    key = generate_cache_key("scale72valid", "valid-1")
    cache_base.mem_cache_delete(key)
    try:
        assert fn("valid-1") == peer_value
        assert calls == []
        assert cache_base.mem_cache_get(key) == peer_value
    finally:
        cache_base.mem_cache_delete(key)
