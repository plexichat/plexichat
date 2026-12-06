"""Bounded decode of the peer-writable shared messaging cache read path.

``BaseService._cache_get`` hydrates a per-service local cache from the shared
``msg_cache:{Service}:{key}`` key. Any worker can write that key, so a poisoned
payload reaches every worker and used to be fed straight through ``cache_get``
(json.loads + reconstruct_object) and installed into ``self._cache`` -- later
reads serve that copy verbatim, and callers such as ``is_participant`` treat it
as an authz decision. The read path now bounds the raw payload before parsing
and fails closed (returns the default, installs nothing). All clients here are
in-process fakes -- no live Valkey and no sleeps.
"""

import json

import pytest

import src.core.database as db
from src.core.messaging.services.base import (
    BaseService,
    MAX_CACHED_SERVICE_VALUE_BYTES,
    MAX_CACHED_SERVICE_VALUE_DEPTH,
    decode_cached_service_value,
)

pytestmark = pytest.mark.unit

KEY = ("participants", 4242)


def _service():
    svc = object.__new__(BaseService)
    svc._cache = {}
    svc._cache_ttl = 60.0
    return svc


class FakeClient:
    """In-process stand-in exposing the raw ``get`` the guard reads."""

    def __init__(self, raw):
        self.raw = raw
        self.gets = []

    def get(self, key):
        self.gets.append(key)
        return self.raw

    def get_json(self, key):
        return json.loads(self.raw) if self.raw is not None else None


def _patch(monkeypatch, fake, cache_get=None):
    monkeypatch.setattr(db, "valkey_available", lambda: True)
    monkeypatch.setattr(db, "get_valkey_client", lambda: fake)
    if cache_get is not None:
        monkeypatch.setattr(db, "cache_get", cache_get)


def _deep(depth):
    value = {"leaf": True}
    for _ in range(depth):
        value = {"n": value}
    return value


def test_decoder_accepts_normal_payload():
    payload = {"participant": True, "roles": ["a", "b"], "nested": {"ok": True}}
    assert decode_cached_service_value(payload) == payload
    assert decode_cached_service_value(json.dumps(payload)) == payload
    assert decode_cached_service_value(True) is True


def test_decoder_rejects_oversized_deep_and_nonfinite():
    oversized = "x" * (MAX_CACHED_SERVICE_VALUE_BYTES + 1)
    assert decode_cached_service_value(oversized) is None
    assert decode_cached_service_value(oversized.encode("utf-8")) is None
    assert (
        decode_cached_service_value(_deep(MAX_CACHED_SERVICE_VALUE_DEPTH + 4)) is None
    )
    assert decode_cached_service_value({"bad": float("nan")}) is None
    assert decode_cached_service_value(object()) is None


def test_poisoned_peer_value_fails_closed_and_not_installed(monkeypatch):
    poison = json.dumps(_deep(MAX_CACHED_SERVICE_VALUE_DEPTH + 4)).encode("utf-8")
    fake = FakeClient(poison)
    calls = []

    def cache_get(key):
        calls.append(key)
        raise AssertionError("unbounded cache_get must not run for poisoned value")

    _patch(monkeypatch, fake, cache_get)
    svc = _service()

    assert svc._cache_get(KEY, default="MISS") == "MISS"
    assert svc._cache == {}
    assert len(fake.gets) == 1
    assert calls == []


def test_valid_peer_value_still_hits_and_installs(monkeypatch):
    peer_value = True
    fake = FakeClient(json.dumps(peer_value).encode("utf-8"))
    _patch(monkeypatch, fake, lambda key: peer_value)
    svc = _service()

    assert svc._cache_get(KEY, default=False) is True
    assert svc._cache[KEY][0] is True
