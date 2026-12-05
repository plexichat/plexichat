"""SCALE-91: bounded, fail-closed decode on the direct shared-cache read API.

``cache_get``/``cache_get_many`` read raw JSON from the peer-writable Valkey
tier and reconstruct it into this worker's local state (the request-local
coalescing memo and every caller's authz/serialization path).  Unlike the
``@cached`` decorator, this path had no shape/size bound: a sibling worker
could park an oversized or deeply nested document under any key and pin this
worker's ``json.loads`` / ``reconstruct_object``.  The read now routes through
the same bounded decoder used by the decorator; a violation is a miss.  All
clients here are in-process fakes -- no Valkey, no sleeps.
"""

import json

import src.core.database.cache.operations as ops
from src.core.database.cache.base import mem_cache_delete, mem_cache_get
from src.core.database.cache.decorators import (
    MAX_CACHED_VALUE_BYTES,
    MAX_CACHED_VALUE_DEPTH,
)
from src.core.database.cache.request_local import (
    coalesced_cache_get,
    request_cache_scope,
)

_OVERSIZED_KEY = "scale91:oversized"
_DEEP_KEY = "scale91:deep"
_OK_KEY = "scale91:ok"
_BULK_OK = "presence:91ok"
_BULK_POISON = "presence:91poison"


def _deep(depth):
    value = {"leaf": True}
    for _ in range(depth):
        value = {"n": value}
    return value


class FakeClient:
    """In-process shared tier: raw text via ``get``, decoded via ``get_json``."""

    def __init__(self, raw_by_key=None):
        self.raw = dict(raw_by_key or {})
        self.get_calls = []

    def get(self, key):
        self.get_calls.append(key)
        return self.raw.get(key)

    def get_json(self, key):
        v = self.raw.get(key)
        if v is None:
            return None
        return json.loads(v) if isinstance(v, (str, bytes)) else v

    def mget_json(self, keys):
        out = {}
        for k in keys:
            v = self.raw.get(k)
            if v is not None:
                out[k] = json.loads(v) if isinstance(v, (str, bytes)) else v
        return out

    def set_json(self, key, value, ttl=None):
        self.raw[key] = json.dumps(value)
        return True

    def delete(self, *keys):
        for k in keys:
            self.raw.pop(k, None)
        return len(keys)


def _wire(monkeypatch, fake):
    monkeypatch.setattr(ops, "get_client", lambda: fake)
    monkeypatch.setattr(ops, "is_available", lambda: True)


def _cleanup():
    for key in (_OVERSIZED_KEY, _DEEP_KEY, _OK_KEY, _BULK_OK, _BULK_POISON):
        mem_cache_delete(key)


def test_oversized_raw_value_is_refused_before_parse(monkeypatch):
    _cleanup()
    poison = json.dumps({"blob": "z" * (MAX_CACHED_VALUE_BYTES + 1)})
    fake = FakeClient({_OVERSIZED_KEY: poison})
    _wire(monkeypatch, fake)
    try:
        assert ops.cache_get(_OVERSIZED_KEY) is None
        assert mem_cache_get(_OVERSIZED_KEY) is None
        assert fake.get_calls == [_OVERSIZED_KEY]
    finally:
        _cleanup()


def test_deeply_nested_shared_value_is_a_miss(monkeypatch):
    _cleanup()
    poison = json.dumps(_deep(MAX_CACHED_VALUE_DEPTH + 4))
    _wire(monkeypatch, FakeClient({_DEEP_KEY: poison}))
    try:
        assert ops.cache_get(_DEEP_KEY) is None
        assert mem_cache_get(_DEEP_KEY) is None
    finally:
        _cleanup()


def test_bounded_peer_value_still_hits(monkeypatch):
    _cleanup()
    value = {"user_id": 42, "roles": ["a", "b"], "nested": {"ok": True}}
    _wire(monkeypatch, FakeClient({_OK_KEY: json.dumps(value)}))
    try:
        assert ops.cache_get(_OK_KEY) == value
        assert isinstance(ops.cache_get(_OK_KEY)["user_id"], int)
    finally:
        _cleanup()


def test_poisoned_value_not_installed_into_request_memo(monkeypatch):
    _cleanup()
    poison = json.dumps(_deep(MAX_CACHED_VALUE_DEPTH + 4))
    _wire(monkeypatch, FakeClient({_DEEP_KEY: poison}))
    try:
        with request_cache_scope() as store:
            assert coalesced_cache_get(_DEEP_KEY) is None
            assert _DEEP_KEY in store
            assert store[_DEEP_KEY][1] is None
    finally:
        _cleanup()


def test_bulk_read_skips_poisoned_value(monkeypatch):
    _cleanup()
    good = {"user_id": 7, "online": True}
    fake = FakeClient(
        {
            _BULK_OK: json.dumps(good),
            _BULK_POISON: json.dumps(_deep(MAX_CACHED_VALUE_DEPTH + 4)),
        }
    )
    _wire(monkeypatch, fake)
    try:
        assert ops.cache_get_many([_BULK_OK, _BULK_POISON]) == {_BULK_OK: good}
    finally:
        _cleanup()
