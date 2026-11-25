"""Server deletion must sweep every member's cached authorization state.

``ServerOpsMixin.delete_server`` used to clear only ``server:{sid}`` (and only
when Valkey happened to be available), while the HTTP route cleared only the
deleter's ``invalidate_user_servers``. Every other member kept warm
``perms:*`` / ``srv_permission:*`` verdicts, ``has_perm:*`` results, roster
pages, ``is_member``, member-count/fan-out lists and per-viewer server/channel
lists for the deleted server until their TTLs expired.

``CacheOpsMixin._invalidate_member_caches`` is the shared revocation funnel,
but it never cleared the HTTP ``user_servers_api:*:TokenInfo:<uid>`` entry, so
core-only callers (kick/ban/reap, automod/admin/bot) left a removed member's
server list warm. Both gaps are pinned here.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.manager.cache_ops import CacheOpsMixin
from src.core.servers.manager.server_ops import ServerOpsMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

OWNER = 1
MEMBER = 7
OTHER = 8
SID = 10


def _member_funnel_patterns(monkeypatch):
    """Run the shared revocation funnel with its cache backend recorded."""
    import src.core.database as dbmod
    import src.core.servers.manager.cache_ops as cache_ops
    import src.core.servers.manager.member_count_cache as mcc

    deleted = []
    patterns = []
    monkeypatch.setattr(dbmod, "cache_delete", lambda key: deleted.append(key))
    monkeypatch.setattr(dbmod, "invalidate_pattern", lambda pat: patterns.append(pat))
    monkeypatch.setattr(mcc, "invalidate_member_count_cache", lambda: None)

    stub = SimpleNamespace(
        _roster_cache_prefix="srv_roster",
        _invalidate_roster_caches=lambda sid: None,
        _invalidate_permission_caches=lambda sid, uid: None,
    )
    cache_ops.CacheOpsMixin._invalidate_member_caches(stub, SID, MEMBER)
    return deleted, patterns


def test_core_revocation_evicts_api_server_list_key(monkeypatch):
    """The @cached GET /servers key must be dropped by the core funnel."""
    from fnmatch import fnmatch

    from src.core.database.cache.serialization import generate_cache_key

    _deleted, patterns = _member_funnel_patterns(monkeypatch)

    # This is the exact key the ``@cached(prefix="user_servers_api")`` route
    # writes (see test_cache_hardening.py): user 7 must not keep it after a
    # core-only kick/ban/reap that never reaches the HTTP revocation helper.
    token = type("TokenInfo", (), {"user_id": MEMBER})()
    key = generate_cache_key("user_servers_api", current_user=token)
    assert key == "user_servers_api:current_user:TokenInfo:7"
    assert any(fnmatch(key, pat) for pat in patterns), (
        "the warm API server-list key is not matched by any eviction pattern"
    )
    # Scoped to one viewer -- no unqualified ``user_servers_api:*`` wipe.
    other_key = key.replace(":7", ":8")
    assert not any(fnmatch(other_key, pat) for pat in patterns)


class _FakeDb:
    def __init__(self, member_ids):
        self.member_ids = member_ids
        self.executed = []

    def execute(self, query, params=()):
        self.executed.append((query, params))
        return SimpleNamespace(rowcount=1)

    def fetch_all(self, query, params=()):
        self.executed.append((query, params))
        return [{"user_id": uid} for uid in self.member_ids]


class _DeleteHarness(ServerOpsMixin, CacheOpsMixin):
    """C3-linearized harness exposing both mixins without running __init__."""


def test_delete_server_enumerates_members_and_sweeps_caches(monkeypatch):
    """Every member's state is revoked and the server key clears offline."""
    import src.core.database as dbmod
    import src.core.servers.channel_access_cache as cac
    import src.core.servers.manager.server_ops as server_ops
    import src.core.servers.manager.member_count_cache as mcc

    deleted = []
    patterns = []
    record_pattern = lambda pat: patterns.append(pat)
    monkeypatch.setattr(dbmod, "cache_delete", lambda key: deleted.append(key))
    monkeypatch.setattr(dbmod, "invalidate_pattern", record_pattern)
    monkeypatch.setattr(server_ops, "cache_delete", lambda key: deleted.append(key))
    monkeypatch.setattr(server_ops, "invalidate_pattern", record_pattern)
    monkeypatch.setattr(server_ops, "valkey_available", lambda: False)
    monkeypatch.setattr(mcc, "invalidate_member_count_cache", lambda: None)
    monkeypatch.setattr(
        server_ops, "invalidate_member_count_cache", lambda: None
    )

    funnel_calls = []
    monkeypatch.setattr(
        _DeleteHarness,
        "_invalidate_member_caches",
        lambda self, sid, uid: funnel_calls.append((sid, uid)),
    )

    bumps = []
    monkeypatch.setattr(
        cac,
        "get_channel_access_cache",
        lambda: SimpleNamespace(bump=lambda sid, uid=None: bumps.append((sid, uid))),
    )

    stub = object.__new__(_DeleteHarness)
    stub._db = _FakeDb([MEMBER, OTHER])
    stub._config = {}
    stub._get_timestamp = lambda: 12345
    stub.get_server = lambda sid, uid: SimpleNamespace(owner_id=OWNER)
    stub._log_audit = lambda *args, **kwargs: None

    assert server_ops.ServerOpsMixin.delete_server(stub, OWNER, SID) is True

    # Owner + every member row, not just the deleter.
    assert set(funnel_calls) == {(SID, OWNER), (SID, MEMBER), (SID, OTHER)}
    # The guard is gone: the server row clears even with Valkey unavailable.
    assert f"server:{SID}" in deleted
    # Server-wide tiers, including the non-``perms:`` srv_permission keys.
    assert "has_perm:*" in patterns
    assert f"perms:*:{SID}:*" in patterns
    assert f"srv_permission:*:{SID}:*" in patterns
    assert f"srv_roster:*:{SID}:*" in patterns
    assert any(sid == SID for sid, _uid in bumps)
