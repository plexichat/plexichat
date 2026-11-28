"""User cache invalidation must stay inside the mutated user's namespace.

``UsersRouterBase._invalidate_user_cache`` used to invalidate
``user:*<id>*`` / ``user_data:*<id>*``: one profile write evicted every cached
user whose id contained the mutated id as a substring (42 -> 142, 420), so a
multi-node fleet re-fetched a large slice of the user namespace. Stubs are
in-process only -- no live Valkey and no sleeps.
"""

from typing import cast

import pytest

from src.api.routes.users.base import UsersRouterBase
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


def test_invalidate_user_cache_bounds_to_requested_user():
    keys = (
        "user_data:int:42",
        "user_data:42",
        "user:42",
        "user_data:int:142",
        "user_data:int:420",
        "user:142",
        "user:420",
    )
    for key in keys:
        mem_cache_set(key, ["v"], 60)

    UsersRouterBase()._invalidate_user_cache(42)

    # The mutated user's row keys are gone (including the real
    # ``user_data:int:<uid>`` row shape).
    assert mem_cache_get("user_data:int:42") is None
    assert mem_cache_get("user_data:42") is None
    assert mem_cache_get("user:42") is None
    # Unrelated neighbours -- including ids that merely contain "42" -- live.
    assert mem_cache_get("user_data:int:142") is not None
    assert mem_cache_get("user_data:int:420") is not None
    assert mem_cache_get("user:142") is not None
    assert mem_cache_get("user:420") is not None


def test_invalidate_user_cache_rejects_glob_metacharacters():
    for key in ("user_data:int:42", "user_data:int:142"):
        mem_cache_set(key, ["v"], 60)

    UsersRouterBase()._invalidate_user_cache(cast(int, "42:*"))

    assert mem_cache_get("user_data:int:42") is not None
    assert mem_cache_get("user_data:int:142") is not None
