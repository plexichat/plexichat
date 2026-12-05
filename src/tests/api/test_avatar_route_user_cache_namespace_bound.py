"""Avatar mutations must invalidate only the mutated user's cached rows.

The avatar endpoints used ``user:*<user_id>*``: the id was a substring, so a
write for user 42 evicted 142, 420 and any other cached key containing ``42``.
On a scaled fleet that single write forced a fleet-wide re-fetch. Stubs are
in-process only -- no live Valkey and no sleeps.
"""

from typing import cast

import pytest

from src.core.database import invalidate_user_rows
from src.core.database.cache import operations
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _offline_mem_only(monkeypatch):
    _mem_cache.clear()
    monkeypatch.setattr(operations, "get_client", lambda: None)
    monkeypatch.setattr(operations, "is_available", lambda: False)
    yield
    _mem_cache.clear()


def test_avatar_invalidation_is_anchored_to_the_mutated_user():
    owned = (
        "user_data:int:42",
        "user_data:42",
        "user:42",
        "user:42:avatar",
        "user_api:current_user:TokenInfo:42",
        "user_api:bot:7:42",
    )
    neighbours = (
        "user_data:int:142",
        "user_data:int:420",
        "user:142",
        "user:420",
        "user:142:avatar",
        "user_api:current_user:TokenInfo:142",
        "user_api:bot:7:420",
    )
    for key in owned + neighbours:
        mem_cache_set(key, ["v"], 60)

    invalidate_user_rows(42)

    for key in owned:
        assert mem_cache_get(key) is None
    for key in neighbours:
        assert mem_cache_get(key) is not None


def test_avatar_invalidation_rejects_glob_metacharacters():
    keys = ("user:42", "user:142", "user_data:int:42")
    for key in keys:
        mem_cache_set(key, ["v"], 60)

    assert invalidate_user_rows(cast(int, "42:*")) == 0

    for key in keys:
        assert mem_cache_get(key) is not None
