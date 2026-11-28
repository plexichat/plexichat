"""KEK-change invalidation must stay in bounded, glob-safe namespaces.

A KEK mismatch used to follow the bounded sweep with a full-keyspace
``invalidate_pattern("*", _allow_full_keyspace=True)``. Every worker that saw
the mismatch mid-rotation wiped the fleet's shared coordination state --
Snowflake node-id leases, locks, rate-limit buckets, OTP claims, gateway
leases. This guards the prefix builder (anchored, bounded, metachar-free) and
pins the decryption-failure path to the bounded helper only. In-process fake
client: no real Valkey, no sleeps.
"""

import fnmatch
from pathlib import Path

import pytest

from src.core.database.cache import operations as cache_ops
from src.utils.encryption.core import keyring as keyring_module

pytestmark = pytest.mark.unit


class _MemoryValkey:
    def __init__(self, keys):
        self.store = {key: b"v" for key in keys}
        self.keys_calls = []
        self.deleted = []

    def keys(self, pattern):
        self.keys_calls.append(pattern)
        return [k for k in self.store if fnmatch.fnmatchcase(k, pattern)]

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.store:
                del self.store[key]
                self.deleted.append(key)
                removed += 1
        return removed


def _bind(monkeypatch, client):
    monkeypatch.setattr(cache_ops, "get_client", lambda: client)
    monkeypatch.setattr(cache_ops, "is_available", lambda: True)


_SHARED_STATE = (
    "snowflake:node-lease:0",
    "snowflake:node-lease:17",
    "lock:admin:keyring-rotate",
    "ratelimit:int:42",
    "admin_otp_claim:abc123",
    "admin_otp_challenge:def456",
    "gateway:connection:worker-a",
)
_CACHE_KEYS = (
    "token_verify:int:1",
    "user_data:int:1",
    "cache:message_service:get:int:9",
    "current_user_api:int:1",
    "user_profile:int:1",
    "user_by_username:alice",
)


def test_kek_invalidation_spares_cross_worker_neighbours(monkeypatch):
    client = _MemoryValkey(list(_SHARED_STATE) + list(_CACHE_KEYS))
    _bind(monkeypatch, client)

    removed = keyring_module._invalidate_kek_bound_cache()

    assert removed == len(_CACHE_KEYS)
    assert all(k in client.store for k in _SHARED_STATE), (
        "KEK invalidation wiped shared cross-worker security/coordination state"
    )
    assert all(k not in client.store for k in _CACHE_KEYS)
    assert all(p != "*" and p.endswith(":*") for p in client.keys_calls)


@pytest.mark.parametrize("bad", ["cache:*", "*", "cache:?", "cache:[ab]:", "cache"])
def test_kek_prefix_refuses_glob_metacharacters(bad):
    with pytest.raises(ValueError):
        keyring_module._kek_cache_prefix_pattern(bad)


def test_kek_prefix_bounds_length():
    with pytest.raises(ValueError):
        keyring_module._kek_cache_prefix_pattern("c" * 200 + ":")


def test_crafted_prefix_cannot_widen_or_mint_keys(monkeypatch):
    client = _MemoryValkey(list(_SHARED_STATE) + list(_CACHE_KEYS))
    _bind(monkeypatch, client)
    monkeypatch.setattr(
        keyring_module,
        "_KEK_CACHE_INVALIDATION_PREFIXES",
        (_CACHE_KEYS[0][:5], "cache:*"),
    )

    with pytest.raises(ValueError):
        keyring_module._invalidate_kek_bound_cache()

    assert client.keys_calls == []
    assert set(client.store) == set(_SHARED_STATE) | set(_CACHE_KEYS)


def test_decryption_failure_path_has_no_full_keyspace_sweep():
    source = (
        Path(__file__).resolve().parents[3]
        / "src/utils/encryption/core/keyring.py"
    ).read_text()
    assert 'invalidate_pattern("*")' not in source
    assert 'invalidate_pattern("*", _allow_full_keyspace=True)' not in source
    assert "count = _invalidate_kek_bound_cache()" in source
