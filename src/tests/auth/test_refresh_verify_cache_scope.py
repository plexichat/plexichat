"""A single-session refresh must not flush every other user's verify verdicts.

``LifecycleMixin.refresh_session`` rotates exactly one credential: it replaces
the presented token's secret and pushes its expiry forward. The shared
``token_verify:*`` namespace is keyed per credential
(``safe_token_cache_key`` plus an IP/User-Agent binding suffix), so dropping
the whole namespace clears the memoised ``TokenInfo`` of every other
authenticated user. Every one of them then pays for a full DB re-verification
on the next request: a thundering herd driven by one ordinary user's token
rotation (the same issue ``logout`` already fixed by scoping its drop).

The refresh is also a write-then-read: the route re-verifies the freshly
minted token right after the rotation. Keeping the invalidation scoped to the
rotated credential preserves both properties:

* security -- every cached verdict for the rotated (now dead) credential is
  gone, so the old bearer cannot keep authenticating from the 10s cache; and
* availability -- unrelated users' verdicts survive the refresh.
"""

from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.privilege_cache import invalidate_privilege_caches
from src.core.auth.replay import refresh_replay_guard
from src.core.auth.tokens import safe_token_cache_key

pytestmark = pytest.mark.auth

_IP = "198.51.100.51"
_OTHER_IP = "198.51.100.52"
_UA = "refresh-verify-scope/1.0"


@pytest.fixture(autouse=True)
def _clear_verify_cache():
    refresh_replay_guard.clear()
    invalidate_privilege_caches()
    yield
    refresh_replay_guard.clear()
    invalidate_privilege_caches()


def _manager():
    from src.core.auth._lazy import _get_auth_manager

    return _get_auth_manager().get_instance()


def _login(auth_manager, username: str) -> str:
    from src.utils import encryption

    with patch.object(encryption, "verify_password", return_value=True):
        return auth_manager.login(username, "TestPass123!").token


def _warm_keys():
    from src.core.database.cache.base import mem_cache_matching_keys

    return set(mem_cache_matching_keys("token_verify:str:*"))


def test_refresh_invalidates_only_the_rotated_token(
    db, auth_manager, test_user_with_token
):
    mgr = _manager()
    target = test_user_with_token["token"]
    target_uid = int(test_user_with_token["user"].id)

    name = "refresh_scope_other"
    auth_manager.register(
        username=name,
        email=f"{name}@example.com",
        password="TestPass123!",
    )
    other_token = _login(auth_manager, name)

    # Warm the target in two binding contexts: one credential can own several
    # cache entries, and rotation must drop every variant, not just one.
    assert (
        mgr.verify_token(target, ip_address=_IP, user_agent=_UA).user_id == target_uid
    )
    assert (
        mgr.verify_token(target, ip_address=_OTHER_IP, user_agent=_UA).user_id
        == target_uid
    )
    other_uid = mgr.verify_token(other_token, ip_address=_IP, user_agent=_UA).user_id

    before = _warm_keys()
    target_prefix = safe_token_cache_key(target)
    other_prefix = safe_token_cache_key(other_token)
    target_keys = {k for k in before if k.startswith(target_prefix)}
    other_keys = {k for k in before if k.startswith(other_prefix)}
    assert len(target_keys) >= 2, "the target must own >1 warm verdict variant"
    assert other_keys, "the unrelated user must be warm too"

    new_token = mgr.refresh_session(target)
    assert new_token and new_token != target

    after = _warm_keys()
    # Security: every binding variant of the rotated credential is gone.
    assert not {k for k in after if k.startswith(target_prefix)}, (
        "refresh left a cached verdict for the rotated-away credential"
    )
    # Availability: unrelated users' verdicts survive one user's refresh.
    assert other_keys <= after, (
        "one user's refresh flushed "
        f"{len(other_keys - after)} unrelated users' verify keys"
    )

    # Fail-closed: the pre-rotation bearer cannot ride a stale cached verdict.
    with pytest.raises(TokenInvalidError):
        mgr.verify_token(target, ip_address=_IP, user_agent=_UA)

    # The freshly minted credential still verifies (and from its own context).
    assert (
        mgr.verify_token(new_token, ip_address=_IP, user_agent=_UA).user_id
        == target_uid
    )
    # And the unrelated user is still accepted from the surviving cache.
    assert (
        mgr.verify_token(other_token, ip_address=_IP, user_agent=_UA).user_id
        == other_uid
    )
