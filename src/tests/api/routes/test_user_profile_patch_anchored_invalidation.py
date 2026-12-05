"""Profile writes must invalidate only the mutated user's cached rows.

The profile route used ``invalidate_pattern(f"user_data:*{uid}*")`` and
``invalidate_pattern(f"user:{uid}*")`` / ``user_avatar*{uid}*``: the id was a
substring, so a write for user 42 also evicted every cached entry whose id
merely contained ``42`` (142, 420, ...) on every worker in the fleet, and the
globs still missed the real ``user_data:int:<uid>`` row. Both call sites now go
through the anchored, guard-checked ``invalidate_user_rows`` helper. In-memory
only -- no live Valkey and no sleeps.
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.users import profile as profile_mod
from src.api.routes.users.profile import ProfileMixin
from src.core.database.cache import operations, session
from src.core.database.cache.base import _mem_cache, mem_cache_get, mem_cache_set

pytestmark = pytest.mark.unit

UID = 42
OWNED = (
    "user_data:int:42",
    "user_data:42",
    "user:42",
    "user:42:avatar",
    "user_api:current_user:TokenInfo:42",
    "user_api:bot:7:42",
)
NEIGHBOURS = (
    "user_data:int:142",
    "user_data:int:420",
    "user:142",
    "user:420",
    "user:142:avatar",
    "user_api:current_user:TokenInfo:142",
    "user_api:bot:7:420",
)


@pytest.fixture(autouse=True)
def _offline_mem_only(monkeypatch):
    _mem_cache.clear()
    for module in (operations, session):
        monkeypatch.setattr(module, "get_client", lambda: None)
        monkeypatch.setattr(module, "is_available", lambda: False)
    yield
    _mem_cache.clear()


def _prime():
    for key in OWNED + NEIGHBOURS:
        mem_cache_set(key, ["v"], 60)


def _record_patterns(monkeypatch):
    patterns = []
    original = session.invalidate_pattern
    monkeypatch.setattr(
        session,
        "invalidate_pattern",
        lambda pattern: (patterns.append(pattern), original(pattern))[1],
    )
    return patterns


def test_patch_profile_invalidation_anchors_the_id(monkeypatch):
    patterns = _record_patterns(monkeypatch)
    monkeypatch.setattr(profile_mod, "require_user_token", lambda cu: None)
    monkeypatch.setattr(
        api,
        "get_auth",
        lambda: SimpleNamespace(
            get_user=lambda uid: SimpleNamespace(
                id=uid, username="u", avatar_url=None, email="e"
            )
        ),
    )
    monkeypatch.setattr(profile_mod, "log_admin_mutation", lambda *a, **k: None)
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_user_update", lambda *a, **k: None
    )
    monkeypatch.setattr(
        profile_mod, "_user_to_response", lambda user, include_private=False: user
    )

    class _Body:
        def model_dump(self, exclude_unset=True):
            return {}

    _prime()
    ProfileMixin().update_current_user(_Body(), SimpleNamespace(user_id=UID), None)

    for key in OWNED:
        assert mem_cache_get(key) is None, key
    for key in NEIGHBOURS:
        assert mem_cache_get(key) is not None, key
    assert "user_data:*42*" not in patterns
    assert "user_data:int:42" in patterns


def test_avatar_url_write_invalidation_anchors_the_id(monkeypatch):
    patterns = _record_patterns(monkeypatch)
    monkeypatch.setattr(
        api,
        "get_avatars",
        lambda: SimpleNamespace(get_user_avatar=lambda uid: object()),
    )
    monkeypatch.setattr(
        api, "get_db", lambda: SimpleNamespace(execute=lambda *a, **k: None)
    )

    _prime()
    ProfileMixin()._apply_avatar_url_update(UID, "/api/v1/avatars/users/42")

    for key in OWNED:
        assert mem_cache_get(key) is None, key
    for key in NEIGHBOURS:
        assert mem_cache_get(key) is not None, key
    assert "user:42*" not in patterns
    assert "user_avatar*42*" not in patterns
    assert "user:42" in patterns
