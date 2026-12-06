"""Role-wide mutations must retire cached member role snapshots at the write boundary.

``MemberHandler.get_member`` memoises each member's role ids under
``member_data:*`` (30s), and the per-viewer roster tiers embed the same ids.
``RoleAssignmentMixin.remove_role`` evicts those namespaces for the single
target, but ``delete_role`` / ``update_role`` / ``move_role`` change every
holder's role set and funnel through
``CacheOpsMixin._invalidate_server_permission_caches`` -- which used to clear
only the permission-verdict tiers. A deleted/edited role therefore stayed in
the cached Member payloads (including gateway GUILD_MEMBERS_CHUNK ``roles``)
until TTL expiry: a stale permission snapshot on live connections.

These tests drive the real cache-ops funnel with recording doubles and assert
that the member/roster namespaces are dropped alongside the RBAC epoch bump.
They are fail-closed: invalidation is a conservative eviction, never a grant.
"""

import pytest

from src.core.servers.manager.cache_ops import CacheOpsMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

SERVER_ID = 777


class _FakeCacheOps:
    """Only the attributes the shared invalidation funnel actually touches."""

    _roster_cache_prefix = "srv_roster"
    _invalidate_server_permission_caches = (
        CacheOpsMixin._invalidate_server_permission_caches
    )
    _invalidate_roster_caches = CacheOpsMixin._invalidate_roster_caches


@pytest.fixture
def recorded(monkeypatch):
    import src.core.database as db
    import src.core.servers.channel_access_cache as cac
    import src.core.servers.manager.member_role_rows_cache as mrr

    patterns = []
    monkeypatch.setattr(db, "invalidate_pattern", lambda p: patterns.append(p) or 0)

    class _Epochs:
        def __init__(self):
            self.bumps = []

        def bump(self, sid, uid=None):
            self.bumps.append((int(sid), None if uid is None else int(uid)))

    epochs = _Epochs()
    monkeypatch.setattr(cac, "get_channel_access_cache", lambda: epochs)
    cleared = []
    monkeypatch.setattr(
        mrr, "invalidate_member_role_rows_cache", lambda: cleared.append(True)
    )
    return patterns, epochs, cleared


def test_role_wide_mutation_evicts_member_role_snapshots(recorded):
    patterns, epochs, cleared = recorded

    _FakeCacheOps()._invalidate_server_permission_caches(SERVER_ID)

    # Non-vacuity: the permission tiers and the RBAC epoch are still dropped.
    assert f"perms:*:{SERVER_ID}:*" in patterns
    assert f"srv_permission:perms:*:{SERVER_ID}:*" in patterns
    assert "has_perm:*" in patterns
    assert epochs.bumps == [(SERVER_ID, None)]
    assert cleared

    # The gap: cached Member role-id snapshots and roster payloads must go too.
    assert "member_data:*" in patterns, (
        "stale Member.roles survived a role-wide mutation"
    )
    assert "server_members_api:*" in patterns, "stale HTTP roster survived"
    assert "srv_roster:*:%d:*" % SERVER_ID in patterns, "stale core roster survived"


def test_role_mutations_use_the_shared_invalidation_funnel():
    """Ratchet: every role-wide mutation must reach the fixed funnel."""
    from pathlib import Path

    import src.core.servers.handlers.roles.crud as crud

    source = Path(crud.__file__).read_text(encoding="utf-8")
    assert source.count("_invalidate_server_permission_caches(") >= 3
