"""Migration run/rollback must refuse to execute without a durable audit row.

``POST /admin/migrations/{version}/run`` and ``/rollback`` change the schema
irreversibly. They used to execute the migration first and then call the shared
audit sink without inspecting its verdict: a failed audit write (or a migration
that raised half-way) left a mutated database with no queryable admin audit
row. The sibling database router already audits the attempt first and refuses
when the write fails. These tests pin the same fail-closed ordering here.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import migrations as migrations_route
from src.api.routes.admin.migrations import (
    DestructiveActionRequest,
    MigrationRunRequest,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 4242


def _manager():
    manager = MagicMock()
    manager.tracker.get_migration_metadata.return_value = {"irreversible": False}
    manager.tracker.can_run_irreversible_migration.return_value = (True, "ok")
    manager.apply_migration.return_value = {
        "success": True,
        "version": "025",
        "message": "OK",
        "dry_run": True,
    }
    manager.rollback_migration.return_value = {"success": True}
    return manager


def _record(manager, method: str, events):
    """Make ``manager.<method>`` append to ``events`` while keeping its result."""
    mock = getattr(manager, method)
    result = mock.return_value

    def fake(*args, **kwargs):
        events.append((method, args[0]))
        return result

    mock.side_effect = fake


def _audit(audit_result, events):
    def fake_audit(
        request, admin_id, action, target_type, target_id=None, details=None
    ):
        events.append(("audit", action, admin_id, target_id))
        return audit_result

    return fake_audit


def _run(manager, audit_result, events):
    with (
        patch.object(migrations_route, "check_host_restriction"),
        patch.object(
            migrations_route, "require_admin_permission", return_value=ADMIN_ID
        ),
        patch.object(migrations_route, "require_approved_request"),
        patch.object(
            migrations_route, "log_admin_mutation", _audit(audit_result, events)
        ),
    ):
        return asyncio.run(
            migrations_route.run_migration(
                SimpleNamespace(client=None),
                "025",
                MigrationRunRequest(dry_run=True),
                manager=manager,
            )
        )


def _rollback(manager, audit_result, events):
    with (
        patch.object(migrations_route, "check_host_restriction"),
        patch.object(
            migrations_route, "require_admin_permission", return_value=ADMIN_ID
        ),
        patch.object(migrations_route, "require_approved_request"),
        patch.object(
            migrations_route, "log_admin_mutation", _audit(audit_result, events)
        ),
    ):
        return asyncio.run(
            migrations_route.rollback_migration(
                SimpleNamespace(client=None),
                "025",
                DestructiveActionRequest(confirmation="ROLLBACK MIGRATION"),
                manager=manager,
            )
        )


def test_run_migration_refuses_when_audit_write_fails():
    manager = _manager()
    _record(manager, "apply_migration", events := [])
    with pytest.raises(HTTPException) as exc:
        _run(manager, False, events)
    assert exc.value.status_code == 500
    assert manager.apply_migration.call_count == 0, "migration ran without an audit row"
    assert [event[0] for event in events] == ["audit"]


def test_run_migration_audits_before_executing():
    manager = _manager()
    events: list = []
    _record(manager, "apply_migration", events)
    result = _run(manager, True, events)
    assert result.success is True
    assert [event[0] for event in events] == ["audit", "apply_migration"]
    audit = events[0]
    assert audit[1] == "migrations.run"
    assert audit[2] == ADMIN_ID
    assert audit[3] == 25


def test_run_migration_failure_still_leaves_the_audit_row():
    manager = _manager()
    events: list = []
    manager.apply_migration.side_effect = RuntimeError("boom")
    with pytest.raises(HTTPException) as exc:
        _run(manager, True, events)
    assert exc.value.status_code == 500
    assert [event[0] for event in events] == ["audit"]


def test_rollback_migration_refuses_when_audit_write_fails():
    manager = _manager()
    _record(manager, "rollback_migration", events := [])
    with pytest.raises(HTTPException) as exc:
        _rollback(manager, False, events)
    assert exc.value.status_code == 500
    assert manager.rollback_migration.call_count == 0, (
        "rollback ran without an audit row"
    )
    assert [event[0] for event in events] == ["audit"]


def test_rollback_migration_audits_before_executing():
    manager = _manager()
    events: list = []
    _record(manager, "rollback_migration", events)
    result = _rollback(manager, True, events)
    assert result == {"success": True}
    assert [event[0] for event in events] == ["audit", "rollback_migration"]
    audit = events[0]
    assert audit[1] == "migrations.rollback"
    assert audit[2] == ADMIN_ID
    assert audit[3] == 25
