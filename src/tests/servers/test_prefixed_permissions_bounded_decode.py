"""The PREFIXED shared permission cache must pass a bounded decoder.

``srv_permission:perms:{user}:{server}:{channel}`` is written into shared
Valkey by whichever worker resolved the effective permission map and read back
by every sibling worker through the generic ``cache_get``/``get_json`` path.
A stale, malformed or peer-poisoned value used to be returned verbatim from
``get_permissions`` as an authoritative authz decision, with no byte or shape
bound. The reader now routes that tier through a bounded, fail-closed decoder.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json

import src.core.database as db_mod
import src.core.servers.handlers.roles.permissions as perm_mod
from src.core.servers.handlers.roles.permissions import (
    MAX_PREFIXED_PERMISSION_BYTES,
    MAX_PREFIXED_PERMISSION_DEPTH,
    MAX_PREFIXED_PERMISSION_ITEMS,
    MAX_PREFIXED_PERMISSION_KEY_CHARS,
    MAX_PREFIXED_PERMISSION_KEYS,
    MAX_PREFIXED_PERMISSION_NODES,
    MAX_PREFIXED_PERMISSION_STRING_CHARS,
    decode_prefixed_permissions,
)


def test_oversized_raw_is_refused_before_parse():
    raw = json.dumps({"messages.send": True})
    raw += " " * (MAX_PREFIXED_PERMISSION_BYTES + 1)
    assert decode_prefixed_permissions(raw) is None


def test_wide_map_is_refused():
    wide = {f"perm.{i}": True for i in range(MAX_PREFIXED_PERMISSION_KEYS + 1)}
    assert decode_prefixed_permissions(wide) is None


def test_overlong_key_is_refused():
    raw = {"k" * (MAX_PREFIXED_PERMISSION_KEY_CHARS + 1): True}
    assert decode_prefixed_permissions(raw) is None


def test_node_excess_is_refused_within_depth_limit():
    def tree(depth):
        if depth == 0:
            return True
        return {f"k{i}": tree(depth - 1) for i in range(4)}

    # 4^6 leaves => far more than the node ceiling, max depth 7 <= 8.
    raw = tree(6)
    assert MAX_PREFIXED_PERMISSION_DEPTH == 8
    assert len(raw) == 4
    assert decode_prefixed_permissions(raw) is None
    assert MAX_PREFIXED_PERMISSION_NODES == 1024


def test_long_string_value_is_refused():
    raw = {"messages.send": "a" * (MAX_PREFIXED_PERMISSION_STRING_CHARS + 1)}
    assert decode_prefixed_permissions(raw) is None


def test_oversized_sequence_is_refused():
    raw = {"messages.send": ["a"] * (MAX_PREFIXED_PERMISSION_ITEMS + 1)}
    assert decode_prefixed_permissions(raw) is None


def test_malformed_shapes_are_refused():
    bad = (
        "not json",
        '["messages.send"]',
        '{"messages.send": 1}',
        '{"messages.send": "true"}',
        {"messages.send": 1},
        {"administrator": "true"},
        {7: True},
        "",
        None,
        7,
        [True],
    )
    for raw in bad:
        assert decode_prefixed_permissions(raw) is None, raw


def test_bounded_bool_map_is_accepted_as_a_copy():
    raw = '{"messages.send": true, "server.manage": false}'
    decoded = decode_prefixed_permissions(raw)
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


def _patch_shared(monkeypatch, value):
    client = _FakeClient(value)

    def _boom(key):
        raise AssertionError(f"memory tier must not serve a present shared key: {key}")

    monkeypatch.setattr(db_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(db_mod, "get_valkey_client", lambda: client)
    monkeypatch.setattr(db_mod, "cache_get", _boom)
    return client


def test_reader_refuses_oversized_shared_snapshot(monkeypatch):
    raw = '{"administrator": true}' + " " * (MAX_PREFIXED_PERMISSION_BYTES + 1)
    client = _patch_shared(monkeypatch, raw)
    key = "srv_permission:perms:1:2:0"
    assert perm_mod._read_prefixed_shared_permissions(key) is None
    assert client.keys == [key]


def test_reader_refuses_non_bool_grants(monkeypatch):
    client = _patch_shared(monkeypatch, '{"administrator": 1, "server.manage": "true"}')
    assert (
        perm_mod._read_prefixed_shared_permissions("srv_permission:perms:1:2:0") is None
    )
    assert len(client.keys) == 1


def test_reader_accepts_valid_bounded_snapshot(monkeypatch):
    _patch_shared(monkeypatch, '{"messages.send": true}')
    result = perm_mod._read_prefixed_shared_permissions("srv_permission:perms:1:2:0")
    assert result == {"messages.send": True}


def test_reader_falls_back_to_memory_tier_when_shared_absent(monkeypatch):
    calls = []

    class _NoClient:
        def get(self, key):
            calls.append(key)
            return None

    monkeypatch.setattr(db_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(db_mod, "get_valkey_client", lambda: _NoClient())
    monkeypatch.setattr(db_mod, "cache_get", lambda key: {"messages.send": True})
    key = "srv_permission:perms:1:2:0"
    assert perm_mod._read_prefixed_shared_permissions(key) == {"messages.send": True}
    assert calls == [key]
