"""Channel override mutations must retire cached member/roster snapshots.

``MemberHandler.get_member`` memoises each member's role ids under
``member_data:*`` (30s), and the HTTP (``server_members_api``) and core
(``srv_roster``) roster tiers embed the same authorization snapshot. The
server role-wide funnel now evicts all three at its mutation boundary, and
kick/ban reach them through ``CacheOpsMixin._invalidate_member_caches``, but
``set_channel_override`` / ``delete_channel_override`` bumped only the RBAC
epoch and cleared permission-verdict tiers: the TTL-only member/roster
payloads survived the override mutation until expiry.

These tests drive both real override mutators with recording doubles and
assert the member/roster namespaces are dropped alongside the existing
permission evictions and epoch bump. Fail-closed: eviction only, never a
grant.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.handlers.roles.overrides import RoleOverrideMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

SERVER_ID = 777
CHANNEL_ID = 778
USER_ID = 779
TARGET_ID = 780


class _Epochs:
    def __init__(self):
        self.bumps = []

    def bump(self, sid, uid=None):
        self.bumps.append((int(sid), None if uid is None else int(uid)))


@pytest.fixture
def recorded(monkeypatch):
    import src.core.database as db
    import src.core.servers.handlers.roles.overrides as overrides

    patterns = []
    monkeypatch.setattr(db, "invalidate_pattern", lambda p: patterns.append(p) or 0)

    epochs = _Epochs()
    monkeypatch.setattr(overrides, "get_channel_access_cache", lambda: epochs)
    monkeypatch.setattr(overrides, "validate_permission_dict", lambda v: None)
    monkeypatch.setattr(overrides, "check_permissions_grantable", lambda *a, **k: None)

    class _Db:
        def fetch_one(self, *a, **k):
            return None

        def execute(self, *a, **k):
            return None

        def begin_transaction(self):
            import contextlib

            return contextlib.nullcontext(self)

        def rollback(self):
            pass

        def commit(self):
            pass

    class _Manager:
        def _permission_cache_key(self, prefix, key):
            if (
                prefix == self._permission_cache_prefix
                and isinstance(key, tuple)
                and len(key) == 3
            ):
                return f"perms:{int(key[0])}:{int(key[1])}:{int(key[2])}"
            return key

        _permission_cache_prefix = "srv_permission:"

        def __init__(self):
            self.invalidations = []

        def get_channel(self, channel_id, user_id):
            return SimpleNamespace(id=channel_id, server_id=SERVER_ID)

        def require_permission(self, *a, **k):
            return None

        def _cache_invalidate(self, prefix, key=None):
            self.invalidations.append((prefix, key))

        def _get_timestamp(self):
            return 1

        def _generate_id(self):
            return 9000

        def _log_audit(self, *a, **k):
            return None

    handler = object.__new__(RoleOverrideMixin)
    handler.manager = _Manager()
    handler.db = _Db()
    handler._guard_override_target = lambda *a, **k: None
    handler.get_permissions = lambda *a, **k: {}
    handler.get_channel_override = lambda *a, **k: SimpleNamespace(id=1)
    return handler, patterns, epochs


def _assert_shared_invalidation(patterns, epochs, handler):
    # Non-vacuity: the permission tiers, prefixed tier and RBAC epoch are
    # still dropped by the existing mutation boundary.
    assert "has_perm:*" in patterns
    assert handler.manager.invalidations
    assert epochs.bumps == [(SERVER_ID, None)]
    # The gap: cached member role snapshots and both roster tiers must go too.
    assert "member_data:*" in patterns, "stale Member.roles survived an override"
    assert "server_members_api:*" in patterns, "stale HTTP roster survived"
    assert f"srv_roster:*:{SERVER_ID}:*" in patterns, "stale core roster survived"


@pytest.mark.parametrize("target_type", ["role", "member"])
def test_set_override_evicts_member_snapshots(recorded, target_type):
    handler, patterns, epochs = recorded
    result = handler.set_channel_override(
        USER_ID, CHANNEL_ID, target_type, TARGET_ID, allow={"view_channel": True}
    )
    assert result is not None
    _assert_shared_invalidation(patterns, epochs, handler)


@pytest.mark.parametrize("target_type", ["role", "member"])
def test_delete_override_evicts_member_snapshots(recorded, target_type):
    handler, patterns, epochs = recorded
    assert (
        handler.delete_channel_override(USER_ID, CHANNEL_ID, target_type, TARGET_ID)
        is True
    )
    _assert_shared_invalidation(patterns, epochs, handler)
