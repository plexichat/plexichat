"""An in-flight permission verdict must not outlive the revocation that races it.

``RolePermissionMixin.has_permission`` computes the authoritative decision
outside the bounded ``channel_access_cache``. The cache key carries the scope's
RBAC epoch, and every channel-override rewrite / kick bumps that epoch at the
mutation boundary. The resolver is slow (owner, member, roles and overrides),
so a revocation can commit while a check is in flight. The old code re-derived
the epoch inside ``put`` and filed the PRE-revocation ALLOW under the NEW epoch,
where it was replayed for the whole decision TTL: the invalidation had already
run, but an in-flight write repopulated the freshly invalidated namespace.

The tests drive the real ``has_permission`` flow with a fake authoritative
resolver that fires the bump mid-computation, and assert the stale ALLOW is no
longer reachable at the next check (fail closed). An uncontended check is still
memoized, so the guard cannot pass vacuously by disabling the cache.
"""

import pytest

from src.core.servers.channel_access_cache import (
    ChannelAccessCache,
    _LocalOnlySharedEpochStore,
)
from src.core.servers.handlers.roles.permissions import RolePermissionMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

SERVER = 777
CHANNEL = 778
USER = 779
PERMISSION = "messages.send"


@pytest.fixture
def cache(monkeypatch):
    isolated = ChannelAccessCache(shared_epochs=_LocalOnlySharedEpochStore())
    import src.core.servers.handlers.roles.permissions as perms

    monkeypatch.setattr(perms, "get_channel_access_cache", lambda: isolated)
    isolated.clear()
    yield isolated
    isolated.clear()


def _handler(resolver):
    handler = object.__new__(RolePermissionMixin)
    handler._compute_has_permission = resolver
    return handler


def test_revocation_during_resolution_retires_in_flight_verdict(cache):
    """A kick/override commit between the miss and the put is not replayed."""

    def resolver(user_id, server_id, permission, channel_id):
        # The revocation commits after the cache miss, before the verdict is
        # filed. This is the epoch bump the real mutation boundary performs.
        cache.bump(server_id, user_id)
        return True

    handler = _handler(resolver)
    assert handler.has_permission(USER, SERVER, PERMISSION, CHANNEL) is True

    # The pre-revocation ALLOW must be unreachable under the new epoch. The
    # next check recomputes from the authoritative source, which now denies.
    deny = _handler(lambda *a, **k: False)
    assert deny.has_permission(USER, SERVER, PERMISSION, CHANNEL) is False


def test_put_with_captured_version_cannot_revive_stale_decision(cache):
    """Cache-level pin: filing under the captured version cannot resurrect."""
    captured = cache.version(SERVER, USER)
    assert cache.get(SERVER, USER, CHANNEL, PERMISSION) is None
    cache.bump(SERVER, USER)
    cache.put(
        SERVER, USER, CHANNEL, PERMISSION, True, version=captured
    )
    assert cache.get(SERVER, USER, CHANNEL, PERMISSION) is None


def test_uncontended_check_is_still_memoized(cache):
    """Non-vacuity: without a mutation the verdict is cached as before."""
    calls = []

    def resolver(user_id, server_id, permission, channel_id):
        calls.append(1)
        return True

    handler = _handler(resolver)
    assert handler.has_permission(USER, SERVER, PERMISSION, CHANNEL) is True
    assert handler.has_permission(USER, SERVER, PERMISSION, CHANNEL) is True
    assert len(calls) == 1
    assert cache.stats()["hits"] >= 1
