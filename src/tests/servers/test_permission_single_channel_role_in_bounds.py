"""PERF: the single-channel permission check must chunk its role-id IN list.

``RolePermissionMixin.get_permissions`` is on the per-request hot path.  With a
channel id it resolves the member's role overrides with one statement::

    channel_id = ? AND target_type = 'role' AND target_id IN (?, ...)

The role set is attacker-growable -- a server can create and assign thousands
of roles -- so one bind per role crossed SQLite's variable ceiling and failed
the whole request (the same failure the batch resolver already fixed).  The
ids must be chunked with every statement at or below the repo-wide 500-bind
budget while returning the identical permission verdict.
"""

import pytest

from src.core.servers.handlers.roles.permissions import (
    _MEMBER_CHANNEL_CHUNK,
    RolePermissionMixin,
)

pytestmark = [pytest.mark.unit, pytest.mark.servers]

MAX_BIND_PARAMS = 500


class _RecordingDB:
    """Records every bind and answers role overrides only for bound pairs."""

    def __init__(self, overrides=()):
        self.calls = []
        self._overrides = [dict(row) for row in overrides]

    def fetch_one(self, sql, params=()):
        if "FROM srv_servers" in sql:
            return {"owner_id": 999}  # never the requesting member
        return None  # no member override

    def fetch_all(self, sql, params=()):
        params = tuple(params)
        self.calls.append((sql, params))
        if "target_type = 'role'" not in sql:
            return []
        n = sql.split("target_id IN (", 1)[1].split(")", 1)[0].count("?")
        channel_id = params[0]
        targets = set(params[1 : 1 + n])
        return [
            dict(row)
            for row in self._overrides
            if row["channel_id"] == channel_id
            and row["target_type"] == "role"
            and row["target_id"] in targets
        ]


class _Manager:
    def _permission_cache_key(self, prefix, key):
        if (
            prefix == self._permission_cache_prefix
            and isinstance(key, tuple)
            and len(key) == 3
        ):
            return f"perms:{int(key[0])}:{int(key[1])}:{int(key[2])}"
        return key

    def __init__(self, role_rows=()):
        self._permission_cache_prefix = "srv_permission:perms:"
        self._server_owner_cache_prefix = "srv_permission:owner:"
        self._role_rows = [dict(r) for r in role_rows]
        self.warmed = []

    def _cache_get(self, prefix, key):
        return None

    def _cache_set(self, prefix, key, value):
        self.warmed.append((prefix, key, value))

    def _get_member_role_rows(self, server_id, user_id, member=None):
        return [dict(r) for r in self._role_rows]

    def get_member(self, server_id, user_id):
        return {"id": 10, "user_id": user_id, "timeout_until": None}

    def _get_timestamp(self):
        return 0


class _Handler(RolePermissionMixin):
    def __init__(self, db, role_rows=()):
        self.db = db
        self.manager = _Manager(role_rows)


def _roles(n):
    return [{"id": rid, "position": rid, "permissions": {}} for rid in range(1, n + 1)]


def test_single_channel_role_ids_are_chunked(monkeypatch):
    """1200 role ids must become several bounded statements, not one huge one."""
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    db = _RecordingDB()
    handler = _Handler(db, _roles(1200))

    result = handler.get_permissions(7, 1, 42)

    assert isinstance(result, dict)
    role_calls = list(db.calls)
    assert role_calls
    assert all(sql.count("?") == len(p) for sql, p in role_calls)
    assert all(len(p) <= MAX_BIND_PARAMS for _, p in role_calls), [
        len(p) for _, p in role_calls
    ]
    expected = (1200 + _MEMBER_CHANNEL_CHUNK - 1) // _MEMBER_CHANNEL_CHUNK
    assert len(role_calls) == expected
    seen = {tid for _, p in role_calls for tid in p[1:]}
    assert seen == set(range(1, 1201)), "no role id may be dropped by chunking"


def test_single_channel_chunking_preserves_verdict_and_order(monkeypatch):
    """Overrides from different chunks are all applied, position order intact."""
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    overrides = [
        {
            "channel_id": 42,
            "target_type": "role",
            "target_id": 1,
            "allow": {"messages.read": True},
            "deny": {},
        },
        {
            "channel_id": 42,
            "target_type": "role",
            "target_id": 1200,
            "allow": {},
            "deny": {"messages.read": True},
        },
        {
            "channel_id": 42,
            "target_type": "role",
            "target_id": 600,
            "allow": {"messages.read": True},
            "deny": {},
        },
    ]
    db = _RecordingDB(overrides)
    handler = _Handler(db, _roles(1200))

    result = handler.get_permissions(7, 1, 42)

    # Highest position (role 1200) wins over roles 1 and 600.
    assert result["messages.read"] is False
    assert all(len(p) <= MAX_BIND_PARAMS for _, p in db.calls)


def test_single_channel_duplicate_role_ids_do_not_duplicate_overrides(monkeypatch):
    """A duplicated role id must not apply the same override twice."""
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)
    roles = _roles(600) + [{"id": 600, "position": 600, "permissions": {}}]
    overrides = [
        {
            "channel_id": 42,
            "target_type": "role",
            "target_id": 600,
            "allow": {"messages.read": True},
            "deny": {},
        }
    ]
    db = _RecordingDB(overrides)
    handler = _Handler(db, roles)

    handler.get_permissions(7, 1, 42)

    applied = sum(1 for _, p in db.calls for tid in p[1:] if tid == 600)
    assert applied == 1
