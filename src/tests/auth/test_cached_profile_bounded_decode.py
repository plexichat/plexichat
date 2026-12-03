"""Peer-writable profile cache snapshots must be bounded before use.

``user_profile:{uid}`` is written to shared Valkey by whichever worker
resolved it and mirrored into each process's L1. A corrupt or peer-poisoned
entry used to be fed straight to ``json.loads`` and installed as a trusted
profile with no byte/shape bound. The reader now routes it through a bounded,
fail-closed decoder: a refused value is a cache miss and the authoritative
user row is recomputed.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json

import src.core.auth.managers.profile as profile_mod
import src.core.database as db_mod
import src.core.database.cache.base as base_mod
from src.core.auth.managers.profile import (
    MAX_CACHED_PROFILE_BYTES,
    MAX_CACHED_PROFILE_DEPTH,
    MAX_CACHED_PROFILE_NODES,
    MAX_CACHED_PROFILE_STRING_CHARS,
    decode_cached_profile,
)


def _profile(**over):
    p = {
        "id": 7,
        "username": "u",
        "created_at": 1,
        "permissions": {"read": True},
        "account_type": "user",
        "avatar_url": "",
        "badges": [],
    }
    p.update(over)
    return p


def test_oversized_raw_refused_before_parse():
    raw = json.dumps(_profile()) + " " * (MAX_CACHED_PROFILE_BYTES + 1)
    assert decode_cached_profile(raw) is None


def test_deep_and_wide_structures_refused():
    nested = _profile()
    node = nested
    for _ in range(MAX_CACHED_PROFILE_DEPTH + 2):
        node["x"] = {}
        node = node["x"]
    assert decode_cached_profile(nested) is None
    assert (
        decode_cached_profile(_profile(badges=["x"] * (MAX_CACHED_PROFILE_NODES + 1)))
        is None
    )


def test_oversized_string_and_key_refused():
    assert (
        decode_cached_profile(
            _profile(username="x" * (MAX_CACHED_PROFILE_STRING_CHARS + 1))
        )
        is None
    )
    assert decode_cached_profile({"created_at": 1, "k" * 257: 1}) is None


def test_malformed_and_non_json_values_refused():
    for raw in ("not json", "", b"\xff", {1: "x"}, object(), None, 7, [1], {"id": 7}):
        assert decode_cached_profile(raw) is None, raw


def test_bounded_profile_accepted():
    p = _profile()
    assert decode_cached_profile(p) == p
    assert decode_cached_profile(json.dumps(p)) == p


class _FakeClient:
    """In-process stand-in for the shared Valkey JSON client."""

    def __init__(self, value):
        self.value = value
        self.gets = []

    def mget_json(self, keys):
        self.gets.extend(keys)
        return {k: self.value for k in keys}

    def get_json(self, key):
        self.gets.append(key)
        return self.value


class _FakeDB:
    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=()):
        self.calls.append(tuple(params))
        return [
            {
                "id": uid,
                "username": "db",
                "created_at": 1,
                "permissions": "{}",
                "account_type": "user",
                "badges": None,
            }
            for uid in params
        ]


def _mixin(db):
    m = profile_mod.ProfileMixin()
    m._db = db
    m._json_loads = lambda data: json.loads(data) if data else None
    return m


def _install(monkeypatch, value):
    client = _FakeClient(value)
    db = _FakeDB()
    monkeypatch.setattr(db_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(db_mod, "cache_get_many", client.mget_json)
    monkeypatch.setattr(db_mod, "cache_set", lambda *a, **k: True)
    monkeypatch.setattr(base_mod, "mem_cache_get", lambda key: None)
    monkeypatch.setattr(base_mod, "mem_cache_set", lambda *a, **k: None)
    return client, db


def test_poisoned_shared_snapshot_recomputes_authoritatively(monkeypatch):
    poisoned = _profile(badges=["x"] * (MAX_CACHED_PROFILE_NODES + 1))
    client, db = _install(monkeypatch, poisoned)
    result = _mixin(db).get_user_profiles_bulk([7])
    assert result["7"]["username"] == "db"
    assert db.calls == [(7,)]
    assert client.gets == ["user_profile:7"]


def test_valid_shared_snapshot_served_without_recompute(monkeypatch):
    client, db = _install(monkeypatch, _profile(username="peer"))
    result = _mixin(db).get_user_profiles_bulk([7])
    assert result["7"]["username"] == "peer"
    assert db.calls == []
    assert client.gets == ["user_profile:7"]
