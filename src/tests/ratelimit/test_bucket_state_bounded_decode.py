"""Bounded, fail-closed decode of the peer-writable shared bucket state.

``ValkeyStorage`` reads bucket JSON written by any sibling worker into the
shared tier. The old path fed raw text straight to ``get_json``'s unbounded
``json.loads`` and installed the decoded mapping as the mutable enforcement
bucket. Reads now apply a byte ceiling before parse plus hard shape limits;
any violation is a cache miss and mutators start from an empty bucket. Every
fake below is fully in-process -- no real Valkey, no sleeps, no network.
"""

import json

import pytest

import src.core.ratelimit.storage.valkey as valkey_module
from src.core.ratelimit.storage import ValkeyStorage
from src.core.ratelimit.storage.valkey import (
    MAX_BUCKET_STATE_BYTES,
    MAX_BUCKET_STATE_DEPTH,
    decode_bucket_state,
)


class _RawFakeClient:
    """Shared-tier stand-in that serves RAW JSON text, never decoded objects."""

    def __init__(self, raw_by_key):
        self.raw = dict(raw_by_key)
        self.ttl_values = {}
        self.loads_calls = 0
        self.locks = {}

    def get(self, key):
        return self.raw.get(key)

    async def aget(self, key):
        return self.get(key)

    def _decode(self, raw):
        self.loads_calls += 1
        return json.loads(raw) if raw is not None else None

    def get_json(self, key):
        return self._decode(self.get(key))

    async def aget_json(self, key):
        return self.get_json(key)

    def set_json(self, key, state, ttl=None):
        self.raw[key] = json.dumps(state)
        self.ttl_values[key] = ttl

    async def aset_json(self, key, state, ttl=None):
        self.set_json(key, state, ttl)

    def acquire_lock(self, key, timeout=1.0):
        if key in self.locks:
            return None
        self.locks[key] = "tok"
        return "tok"

    def release_lock(self, key, token):
        self.locks.pop(key, None)

    async def aacquire_lock(self, key, timeout=1.0):
        return self.acquire_lock(key, timeout)

    async def arelease_lock(self, key, token):
        self.release_lock(key, token)

    def keys(self, pattern):
        prefix = pattern[:-1] if pattern.endswith("*") else pattern
        return [k for k in self.raw if k.startswith(prefix)]

    async def akeys(self, pattern="*"):
        return self.keys(pattern)

    def ttl(self, key):
        return 86400

    async def attl(self, key):
        return self.ttl(key)

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.raw:
                del self.raw[key]
                removed += 1
        return removed

    async def adelete(self, *keys):
        return self.delete(*keys)


class _DecodedOnlyFakeClient:
    """Client exposing only the higher-level JSON helper (no raw get tier)."""

    def __init__(self, raw_by_key):
        self.raw = dict(raw_by_key)
        self.loads_calls = 0

    def get_json(self, key):
        self.loads_calls += 1
        raw = self.raw.get(key)
        return json.loads(raw) if raw is not None else None

    async def aget_json(self, key):
        return self.get_json(key)


@pytest.fixture
def make_storage(monkeypatch):
    def _make(raw_by_key=None, client_cls=_RawFakeClient):
        client = client_cls(raw_by_key or {})
        monkeypatch.setattr(valkey_module, "get_client", lambda: client)
        monkeypatch.setattr(valkey_module, "is_available", lambda: True)
        return ValkeyStorage(), client

    return _make


def _deep(depth):
    node = 1
    for _ in range(depth):
        node = {"n": node}
    return node


def test_decode_bucket_state_accepts_valid_payload():
    payload = {"tokens": 5, "last_update": 123.5, "hourly_count": 2, "tags": ["a"]}
    assert decode_bucket_state(payload) == payload
    assert decode_bucket_state(json.dumps(payload)) == payload
    assert decode_bucket_state(json.dumps(payload).encode("utf-8")) == payload


def test_decode_bucket_state_applies_byte_ceiling_before_parse():
    oversized = "x" * (MAX_BUCKET_STATE_BYTES + 1)
    assert decode_bucket_state(oversized) is None
    assert decode_bucket_state(oversized.encode("utf-8")) is None


def test_decode_bucket_state_rejects_bad_shapes():
    assert decode_bucket_state([1, 2, 3]) is None
    assert decode_bucket_state("not json") is None
    assert decode_bucket_state(None) is None
    assert decode_bucket_state(_deep(MAX_BUCKET_STATE_DEPTH + 4)) is None
    assert decode_bucket_state({str(i): i for i in range(4096)}) is None
    assert decode_bucket_state({"blob": "z" * (20 * 1024)}) is None
    assert decode_bucket_state({"x" * 300: 1}) is None
    assert decode_bucket_state({"bad": float("nan")}) is None
    assert decode_bucket_state({"bad": float("inf")}) is None
    assert decode_bucket_state({1: "non-string key"}) is None


def test_get_bucket_rejects_oversized_raw_without_parsing(make_storage):
    storage, client = make_storage(
        {"ratelimit:u:1": "x" * (MAX_BUCKET_STATE_BYTES + 1)}
    )
    assert storage.get_bucket("u:1") is None
    # Byte ceiling runs before json.loads, so the fake decoder is never called.
    assert client.loads_calls == 0


def test_get_bucket_decodes_valid_shared_state(make_storage):
    raw = json.dumps({"tokens": 3, "last_update": 10})
    storage, client = make_storage({"ratelimit:k": raw})
    assert storage.get_bucket("k") == {"tokens": 3, "last_update": 10}
    # Raw GET is decoded inside the bounded decoder via module-level json.loads,
    # so the fake's higher-level get_json helper is never invoked.
    assert client.loads_calls == 0


def test_increment_does_not_install_poisoned_state(make_storage):
    poisoned = json.dumps(_deep(MAX_BUCKET_STATE_DEPTH + 6))
    storage, client = make_storage({"ratelimit:ctr": poisoned})
    assert storage.increment("ctr", "hits", 2) == 2
    assert client.raw["ratelimit:ctr"] == json.dumps({"hits": 2})


@pytest.mark.asyncio
async def test_aget_bucket_rejects_deep_raw_without_parsing(make_storage):
    raw = json.dumps(_deep(MAX_BUCKET_STATE_DEPTH + 5))
    storage, client = make_storage({"ratelimit:k": raw})
    assert await storage.aget_bucket("k") is None
    assert client.loads_calls == 0


@pytest.mark.asyncio
async def test_aincrement_does_not_install_poisoned_state(make_storage):
    poisoned = json.dumps(_deep(MAX_BUCKET_STATE_DEPTH + 6))
    storage, client = make_storage({"ratelimit:ctr": poisoned})
    assert await storage.aincrement("ctr", "hits", 3) == 3
    assert client.raw["ratelimit:ctr"] == json.dumps({"hits": 3})


def test_decoded_only_client_falls_back_under_bounds(make_storage):
    storage, client = make_storage(
        {"ratelimit:k": json.dumps({"tokens": 7})}, _DecodedOnlyFakeClient
    )
    assert storage.get_bucket("k") == {"tokens": 7}
    assert client.loads_calls == 1
