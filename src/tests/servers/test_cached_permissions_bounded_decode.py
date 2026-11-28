"""Cross-worker permission-cache payloads must pass a bounded decoder.

The bare ``perms:{user}:{server}:{channel}`` snapshot is written into shared
Valkey by whichever worker resolved it and read back by sibling workers.  A
malformed or oversized value on that shared channel used to be fed straight to
``json.loads`` and installed as an authoritative permission map in the local
cache, bypassing the validated cross-worker event decoder.  The reader now
routes it through a bounded, fail-closed decoder.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json

import src.core.database as db_mod
import src.core.servers.handlers.roles.permissions as perm_mod
from src.core.servers.handlers.roles.permissions import (
    MAX_CACHED_PERMISSION_BYTES,
    MAX_CACHED_PERMISSION_KEYS,
    decode_cached_permissions,
)


def test_oversized_raw_is_refused_before_parse():
    raw = json.dumps({"messages.send": True})
    raw += " " * (MAX_CACHED_PERMISSION_BYTES + 1)
    assert decode_cached_permissions(raw) is None


def test_wide_map_is_refused():
    wide = {f"perm.{i}": True for i in range(MAX_CACHED_PERMISSION_KEYS + 1)}
    assert decode_cached_permissions(wide) is None


def test_malformed_shapes_are_refused():
    bad = (
        "not json",
        '["messages.send"]',
        '{"messages.send": 1}',
        '{"messages.send": "true"}',
        {"messages.send": 1},
        {"administrator": "true"},
        {"x" * 129: True},
        "",
        None,
        7,
        [True],
    )
    for raw in bad:
        assert decode_cached_permissions(raw) is None, raw


def test_bounded_bool_map_is_accepted_as_a_copy():
    raw = '{"messages.send": true, "server.manage": false}'
    decoded = decode_cached_permissions(raw)
    assert decoded == {"messages.send": True, "server.manage": False}
    decoded["messages.send"] = False
    assert json.loads(raw)["messages.send"] is True


class _FakeClient:
    def __init__(self, value):
        self.value = value
        self.keys = []

    def get(self, key):
        self.keys.append(key)
        return self.value


def _patch_reader(monkeypatch, value):
    client = _FakeClient(value)

    def _boom(key):
        raise AssertionError(f"memory tier must not serve a present shared key: {key}")

    monkeypatch.setattr(db_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(db_mod, "get_valkey_client", lambda: client)
    monkeypatch.setattr(db_mod, "cache_get", _boom)
    return client


def test_reader_refuses_poisoned_shared_snapshot(monkeypatch):
    client = _patch_reader(
        monkeypatch, '{"administrator": 1, "server.manage": "true"}'
    )
    # The int/string "grants" are not genuine booleans -> fail closed.
    assert perm_mod._read_shared_permissions("perms:1:2:0") is None
    assert client.keys == ["perms:1:2:0"]


def test_reader_accepts_valid_bounded_snapshot(monkeypatch):
    _patch_reader(monkeypatch, '{"messages.send": true}')
    assert perm_mod._read_shared_permissions("perms:1:2:0") == {
        "messages.send": True
    }
