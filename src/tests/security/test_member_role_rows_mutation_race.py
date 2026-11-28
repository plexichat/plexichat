"""An in-flight member-role resolution must not outlive a mid-join role write.

``CacheOpsMixin._get_member_role_rows`` resolves a member's roles with a
``srv_roles`` / ``srv_member_roles`` join before freezing them into the
bounded, epoch-keyed ``member_role_rows_cache``. The join is slow, so a role
change / kick can commit between the miss and the prime. The old code
re-derived the RBAC epoch inside ``prime_member_role_rows`` and filed the
PRE-revocation rows under the NEW epoch, where they were replayed for the
whole TTL: invalidation had already run, but an in-flight write repopulated
the freshly invalidated namespace with a stale grant.

The test drives the real ``_get_member_role_rows`` flow with a fake resolver
that bumps the epoch mid-join. No sleeps: the mutation is injected
synchronously inside the resolver.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.channel_access_cache import get_channel_access_cache
from src.core.servers.manager import member_role_rows_cache as mrc
from src.core.servers.manager.cache_ops import CacheOpsMixin

pytestmark = [pytest.mark.security, pytest.mark.unit, pytest.mark.servers]

SERVER = 501
USER = 502
MEMBER = 503


class _RacingDB:
    """Serve authoritative rows, firing a mutation callback inside the join."""

    def __init__(self, rows, on_fetch):
        self.rows = rows
        self.on_fetch = on_fetch
        self.calls = []

    def fetch_all(self, query, params=None):
        assert "srv_member_roles" in query
        uid = tuple(params)[0]
        self.calls.append(uid)
        rows = [dict(row) for row in self.rows.get(uid, ())]
        # Mutation commits while the authoritative read is in flight but
        # before the rows are filed in the cache.
        self.on_fetch()
        return rows


class _Manager(CacheOpsMixin):
    def __init__(self, db, members):
        self._db = db
        self._members = members

    def get_member(self, server_id, user_id):
        return self._members.get((int(server_id), int(user_id)))


@pytest.fixture
def isolated_epochs():
    access = get_channel_access_cache()
    with access._lock:
        access._server_epochs.clear()
        access._user_epochs.clear()
    mrc.invalidate_member_role_rows_cache()
    yield
    mrc.invalidate_member_role_rows_cache()
    with access._lock:
        access._server_epochs.clear()
        access._user_epochs.clear()


def test_role_write_during_resolution_retires_in_flight_rows(isolated_epochs):
    """A role write committing mid-join is not replayed under the new epoch."""
    access = get_channel_access_cache()
    holder = {"rows": {MEMBER: [{"id": 1, "name": "mod"}]}}
    state = {"fired": False}

    def commit_mutation():
        if state["fired"]:
            return
        state["fired"] = True
        access.bump(SERVER, USER)
        holder["rows"][MEMBER] = [{"id": 2, "name": "revoked"}]

    db = _RacingDB(holder["rows"], commit_mutation)
    manager = _Manager(db, {(SERVER, USER): SimpleNamespace(id=MEMBER)})

    # The in-flight resolution returns what the DB read saw before the bump.
    assert [dict(r) for r in manager._get_member_role_rows(SERVER, USER)] == [
        {"id": 1, "name": "mod"}
    ]

    # The pre-revocation rows must be unreachable under the new epoch: the
    # next check recomputes from the authoritative source, which now denies.
    assert [dict(r) for r in manager._get_member_role_rows(SERVER, USER)] == [
        {"id": 2, "name": "revoked"}
    ]
    assert len(db.calls) == 2


def test_uncontended_resolution_is_still_memoized(isolated_epochs):
    """Non-vacuity: without a mutation the rows are cached as before."""
    db = _RacingDB({MEMBER: [{"id": 1, "name": "mod"}]}, lambda: None)
    manager = _Manager(db, {(SERVER, USER): SimpleNamespace(id=MEMBER)})

    assert [dict(r) for r in manager._get_member_role_rows(SERVER, USER)] == [
        {"id": 1, "name": "mod"}
    ]
    assert [dict(r) for r in manager._get_member_role_rows(SERVER, USER)] == [
        {"id": 1, "name": "mod"}
    ]
    assert len(db.calls) == 1
