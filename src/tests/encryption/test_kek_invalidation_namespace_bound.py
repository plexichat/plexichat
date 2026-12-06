"""KEK-change cache invalidation must stay inside bounded cache namespaces.

Regression: a KEK mismatch used to call ``invalidate_pattern("*")``, which
SCANs the whole shared Valkey keyspace and deletes every key. In a scaled
deployment that wipes other workers' Snowflake node-id leases, distributed
locks, rate-limit buckets and OTP replay claims -- shared security and
coordination state -- whenever one worker sees a KEK mismatch mid-rotation.
"""

import fnmatch
from pathlib import Path

import pytest

from src.core.database.cache import invalidate_pattern, operations as cache_ops
from src.utils.encryption.core import keyring as keyring_module


class _MemoryValkey:
    """In-memory stand-in exposing only keys()/delete() (no real Valkey)."""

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


def test_kek_change_invalidation_is_namespace_bounded(monkeypatch):
    client = _MemoryValkey(list(_SHARED_STATE) + list(_CACHE_KEYS))
    _bind(monkeypatch, client)

    removed = keyring_module._invalidate_kek_bound_cache()

    assert removed == len(_CACHE_KEYS)
    assert all(k in client.store for k in _SHARED_STATE), (
        "KEK invalidation wiped shared cross-worker security/coordination state"
    )
    assert all(k not in client.store for k in _CACHE_KEYS)
    assert client.keys_calls, "no bounded SCAN pattern was issued"
    assert len(client.keys_calls) <= 8
    assert all(p != "*" and p.endswith(":*") for p in client.keys_calls)
    assert set(client.keys_calls) <= {
        f"{p}*" for p in keyring_module._KEK_CACHE_INVALIDATION_PREFIXES
    }


def test_bare_glob_is_refused_before_wiping_shared_state(monkeypatch):
    """A KEK mismatch must never delete the whole shared keyspace."""
    client = _MemoryValkey(list(_SHARED_STATE) + list(_CACHE_KEYS))
    _bind(monkeypatch, client)

    with pytest.raises(cache_ops.UnsafeCachePatternError):
        invalidate_pattern("*")

    assert set(client.store) == set(_SHARED_STATE) | set(_CACHE_KEYS)
    assert client.keys_calls == [], "a rejected glob must not SCAN the keyspace"


def test_decryption_failure_path_uses_bounded_helper():
    source = (
        Path(__file__).resolve().parents[3] / "src/utils/encryption/core/keyring.py"
    ).read_text()
    assert 'invalidate_pattern("*")' not in source
    assert "count = _invalidate_kek_bound_cache()" in source
