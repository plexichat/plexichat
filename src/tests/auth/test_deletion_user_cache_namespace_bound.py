"""A user deletion must not evict cached users whose ids merely contain it.

The account-deletion helpers used ``user_data:*<uid>*``: scheduling or purging
user 42 also evicted 4, 142 and 420 on every worker, while never clearing the
real ``user_data:int:42`` row key. Stubs are in-process only -- no live
Valkey and no sleeps.
"""

from typing import cast

import pytest

from src.core.auth.managers import deletion
from src.core.database.cache.base import (
    _mem_cache,
    mem_cache_clear_pattern,
    mem_cache_get,
    mem_cache_set,
)

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _offline_mem_only(monkeypatch):
    _mem_cache.clear()
    yield
    _mem_cache.clear()


def _fake_invalidation(monkeypatch):
    patterns = []

    def _invalidate(pattern):
        patterns.append(pattern)
        return mem_cache_clear_pattern(pattern)

    monkeypatch.setattr(deletion, "invalidate_pattern", _invalidate)
    return patterns


def test_deletion_invalidation_anchors_id_and_clears_real_row_key(monkeypatch):
    victim_keys = ("user_data:int:42", "user_data:42", "user_data:42:profile")
    neighbour_keys = (
        "user_data:int:4",
        "user_data:int:142",
        "user_data:int:420",
        "user_data:4",
        "user_data:142",
        "user_data:420",
    )
    for key in victim_keys + neighbour_keys:
        mem_cache_set(key, ["v"], 60)

    patterns = _fake_invalidation(monkeypatch)
    deletion._invalidate_user_data_cache(42)

    assert "user_data:int:42" in patterns
    assert "user_data:42" in patterns
    assert "user_data:42:*" in patterns
    assert all(mem_cache_get(key) is None for key in victim_keys)
    assert all(mem_cache_get(key) is not None for key in neighbour_keys)


def test_deletion_invalidation_rejects_glob_metacharacters(monkeypatch):
    victim = "user_data:int:42"
    other = "user_data:int:142"
    mem_cache_set(victim, ["v"], 60)
    mem_cache_set(other, ["v"], 60)

    patterns = _fake_invalidation(monkeypatch)
    deletion._invalidate_user_data_cache(cast(int, "42:*"))

    assert patterns == []
    assert mem_cache_get(victim) is not None
    assert mem_cache_get(other) is not None
