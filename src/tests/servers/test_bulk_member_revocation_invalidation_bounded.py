"""Bounded-work regression for bulk member revocation cache invalidation.

Deleting a server revokes N members in one request. The shared revocation
funnel also clears server-wide/global cache tiers (``has_perm:*``, member
role rows, roster pages, member count, the server member/channel list
namespaces). Those tiers do not depend on the member id, so invoking the full
funnel once per member repeated the identical invalidation N times. This test
counts the shared-tier invalidations and pins them to a single call while
still checking that every member's identity-scoped keys are evicted.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.manager.cache_ops import CacheOpsMixin
from src.core.servers.manager.server_ops import ServerOpsMixin

pytestmark = [pytest.mark.unit, pytest.mark.servers]

OWNER = 1
SID = 10
N_MEMBERS = 40


class _FakeDb:
    def __init__(self, member_ids):
        self.member_ids = member_ids
        self.executed = []

    def execute(self, query, params=()):
        self.executed.append((query, params))
        return SimpleNamespace(rowcount=1)

    def fetch_all(self, query, params=()):
        return [{"user_id": uid} for uid in self.member_ids]


class _Harness(ServerOpsMixin, CacheOpsMixin):
    """Both mixins without running __init__."""


def test_delete_server_clears_shared_tiers_once_per_request(monkeypatch):
    import src.core.database as dbmod
    import src.core.servers.channel_access_cache as cac
    import src.core.servers.manager.member_count_cache as mcc
    import src.core.servers.manager.server_ops as server_ops_mod

    patterns = []
    deleted = []

    def record_pattern(pat):
        patterns.append(pat)

    monkeypatch.setattr(dbmod, "cache_delete", lambda key: deleted.append(key))
    monkeypatch.setattr(dbmod, "invalidate_pattern", record_pattern)
    monkeypatch.setattr(server_ops_mod, "cache_delete", lambda key: deleted.append(key))
    monkeypatch.setattr(server_ops_mod, "invalidate_pattern", record_pattern)
    monkeypatch.setattr(server_ops_mod, "valkey_available", lambda: False)
    monkeypatch.setattr(mcc, "invalidate_member_count_cache", lambda: None)
    monkeypatch.setattr(
        cac,
        "get_channel_access_cache",
        lambda: SimpleNamespace(bump=lambda *a, **k: None),
    )
    monkeypatch.setattr(_Harness, "_log_audit", lambda *a, **k: None)

    member_ids = list(range(100, 100 + N_MEMBERS))
    stub = object.__new__(_Harness)
    stub._db = _FakeDb(member_ids)
    stub._config = {}
    stub._get_timestamp = lambda: 12345
    stub.get_server = lambda sid, uid: SimpleNamespace(owner_id=OWNER)

    assert ServerOpsMixin.delete_server(stub, OWNER, SID) is True

    # Server-wide/global tiers are identical for all N+1 members: a single
    # invalidation must suffice, not one per revoked member.
    assert patterns.count("has_perm:*") == 1
    assert patterns.count("server_members_api:*") == 1
    assert patterns.count(f"srv_roster:*:{SID}:*") == 1

    # Fail closed: every member's identity-scoped keys are still evicted.
    for uid in [OWNER] + member_ids:
        assert f"is_member:{SID}:{uid}" in deleted
        assert f"srv_member:is_member:{SID}:{uid}" in deleted
        assert f"user_servers:{uid}" in deleted
        assert f"user:servers:{uid}" in deleted
