"""SECURITY: server audit rows must name the server-authenticated actor.

The module-level ``servers.ban_member`` / ``kick_member`` and channel
moderation helpers are public entry points whose ``user_id`` actor is
caller-controlled. They funnel through ``AuditHandler.log_audit`` into
``srv_audit_log.user_id`` (INTEGER affinity: ``True`` -> 1, ``"7"`` -> 7,
``7.9`` -> 7 would promote a coercible non-int into a different, real admin
id). The sink must bind that column to the identity the auth middleware
authenticated for the request. Mirrors the pin/reaction/retention regressions.

Run with::

    pytest -n 0 -q src/tests/security/test_server_audit_actor_authoritative.py
"""

from types import SimpleNamespace

import pytest

from src.core.servers.handlers import audit_handler as audit_mod
from src.core.servers.handlers.audit_handler import AuditHandler
from src.core.servers.models import AuditLogAction

pytestmark = pytest.mark.unit

SERVER_ACTOR = 777
CALLER_ID = 4242


class _RecordingDB:
    def __init__(self):
        self.rows = []

    def execute(self, sql, params=()):
        assert "INSERT INTO srv_audit_log" in sql
        self.rows.append((sql, tuple(params)))
        return SimpleNamespace(rowcount=1)

    def execute_many(self, sql, rows):
        assert "INSERT INTO srv_audit_log" in sql
        self.rows.extend((sql, tuple(row)) for row in rows)
        return len(rows)


def _handler(db):
    manager = SimpleNamespace(
        _db=db,
        _generate_id=lambda: 9001,
        _get_timestamp=lambda: 123456789,
    )
    return AuditHandler(manager)


def test_log_audit_binds_server_authenticated_actor(monkeypatch):
    monkeypatch.setattr(
        audit_mod, "_server_authoritative_actor", lambda _actor: SERVER_ACTOR
    )
    db = _RecordingDB()

    _handler(db).log_audit(10, CALLER_ID, AuditLogAction.MEMBER_BAN, "member", 20)

    assert len(db.rows) == 1
    assert db.rows[0][1][2] == SERVER_ACTOR
    assert db.rows[0][1][2] != CALLER_ID


def test_buffered_log_audit_binds_server_authenticated_actor(monkeypatch):
    monkeypatch.setattr(
        audit_mod, "_server_authoritative_actor", lambda _actor: SERVER_ACTOR
    )
    db = _RecordingDB()
    handler = _handler(db)

    with handler.buffered(capacity=8):
        handler.log_audit(10, CALLER_ID, AuditLogAction.MEMBER_BAN, "member", 20)

    assert len(db.rows) == 1
    assert db.rows[0][1][2] == SERVER_ACTOR
    assert db.rows[0][1][2] != CALLER_ID


def test_fallback_actor_used_without_request_context(monkeypatch):
    monkeypatch.setattr(
        audit_mod, "_server_authoritative_actor", lambda fallback: fallback
    )
    db = _RecordingDB()

    _handler(db).log_audit(10, CALLER_ID, AuditLogAction.MEMBER_BAN, "member", 20)

    assert len(db.rows) == 1
    assert db.rows[0][1][2] == CALLER_ID
