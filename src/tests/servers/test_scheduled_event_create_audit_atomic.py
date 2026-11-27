"""Regression: creating a scheduled event must not commit the event row when
the accompanying audit write fails. ``Database.execute`` auto-commits outside
an explicit transaction, so the event row and its audit row have to land
together; otherwise a failed audit leaves a scheduled event with no trail.
"""

import time

import pytest

pytestmark = pytest.mark.servers


class _AuditInsertFailure(RuntimeError):
    pass


def test_create_event_rolls_back_when_audit_insert_fails(
    server_with_members, monkeypatch
):
    server, owner, _admin, _member, _outsider, _role, servers = server_with_members
    db = servers._event_manager._db

    real_execute = db.execute

    def fail_on_audit_insert(*args, **kwargs):
        query = args[0] if args else kwargs.get("query", kwargs.get("sql", ""))
        if isinstance(query, str) and "INSERT INTO srv_audit_log" in query:
            raise _AuditInsertFailure("injected audit insert failure")
        return real_execute(*args, **kwargs)

    monkeypatch.setattr(db, "execute", fail_on_audit_insert)

    with pytest.raises(_AuditInsertFailure):
        servers.create_scheduled_event(
            user_id=owner.id,
            server_id=server.id,
            name="Audit-fail event",
            start_time=int(time.time() * 1000) + 3_600_000,
            event_type=servers.ScheduledEventType.EXTERNAL,
            location="Test Location",
        )

    row = db.fetch_one(
        "SELECT id FROM srv_scheduled_events WHERE server_id = ? AND name = ?",
        (server.id, "Audit-fail event"),
    )
    assert row is None, "event row survived a failed audit insert"
