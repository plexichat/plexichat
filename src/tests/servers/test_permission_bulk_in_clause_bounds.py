"""Regression: bulk permission IN clauses are bounded to a fixed chunk size.

``get_permissions_bulk`` is reached from the audit-log listing on every
request. It resolves one server id and one member id per candidate server, so
an attacker-growable server-id list used to build a single unbounded
``IN (...)`` in two statements. Past the backend bind-variable cap the whole
request failed. Both statements must split into bounded chunks and return
exactly the same rows.
"""

import pytest

from src.core.servers.manager.permission_ops import (
    PermissionOpsMixin,
    _PERMISSION_BULK_CHUNK_SIZE,
)
from src.core.servers.permission_utils import calculate_base_permissions

pytestmark = pytest.mark.unit

U1 = 4242
N = _PERMISSION_BULK_CHUNK_SIZE * 2 + 7  # deliberately spans three chunks


class _RecordingDB:
    """Fakes the two tables and records every (sql, params) pair."""

    def __init__(self, user_id):
        self.user_id = user_id
        self.calls = []

    def fetch_all(self, sql, params=()):
        params = tuple(params)
        self.calls.append((sql, params))
        q = " ".join(sql.split())
        if "srv_servers s" in q and "srv_members m" in q:
            assert params[0] == self.user_id
            return [
                {"server_id": sid, "owner_id": 0, "member_id": 10_000 + sid}
                for sid in params[1:]
            ]
        if "srv_member_roles mr" in q:
            return [
                {"server_id": mid - 10_000, "permissions": "{}"} for mid in params
            ]
        raise AssertionError(f"unexpected query: {q}")


def _mgr(db):
    obj = object.__new__(PermissionOpsMixin)
    obj._db = db
    return obj


def test_bulk_permissions_in_clauses_are_bounded():
    server_ids = list(range(1, N + 1))
    db = _RecordingDB(U1)

    result = _mgr(db).get_permissions_bulk(U1, server_ids)

    assert set(result) == set(server_ids)
    assert len(db.calls) == 6  # 3 chunks x 2 set-based queries
    for sql, params in db.calls:
        assert sql.count("?") <= _PERMISSION_BULK_CHUNK_SIZE + 1
        assert 0 < len(params) <= _PERMISSION_BULK_CHUNK_SIZE + 1
    base_ids = [
        sid
        for sql, params in db.calls
        if "srv_servers s" in sql
        for sid in params[1:]
    ]
    assert base_ids == server_ids
    role_ids = [
        mid
        for sql, params in db.calls
        if "srv_member_roles mr" in sql
        for mid in params
    ]
    assert role_ids == [10_000 + sid for sid in server_ids]
    expected = calculate_base_permissions([], False)
    assert all(result[sid] == expected for sid in server_ids)


def test_bulk_permissions_member_in_is_bounded():
    """The member-id IN list is bounded when every server yields a member."""
    server_ids = list(range(1, _PERMISSION_BULK_CHUNK_SIZE + 1))
    db = _RecordingDB(U1)

    result = _mgr(db).get_permissions_bulk(U1, server_ids)

    role_calls = [
        (sql, params)
        for sql, params in db.calls
        if "srv_member_roles mr" in sql
    ]
    assert len(role_calls) == 1
    assert len(role_calls[0][1]) == _PERMISSION_BULK_CHUNK_SIZE
    assert all(sql.count("?") <= _PERMISSION_BULK_CHUNK_SIZE for sql, _ in role_calls)
    assert set(result) == set(server_ids)
