"""Admin user mutations must leave an audit row.

The user-management and lifecycle admin routes change account state
(storage-quota overrides, badges, internal notes, scheduled-deletion
cancellation/delay), but several of them mutated the database without writing
anything to the shared admin audit sink.  These tests call the handlers on the
real composed router with a request double and assert the sink receives the
authenticated actor, a stable action and the target user -- and that
admin-supplied free text (quota note, internal notes) is never forwarded.
"""

import asyncio
import json
import time
from types import SimpleNamespace

import pytest

import src.api as api
import src.api.routes.admin.users.lifecycle as lifecycle
import src.api.routes.admin.users.management as management
from src.api.routes.admin.users.composer import AdminUsersRouter
from src.api.schemas.admin import UserNotesUpdate

ADMIN_ID = 77
USER_ID = 4242
CLIENT_IP = "203.0.113.9"
SECRET_NOTE = "SECRET-quota-note api_key=sk-abcdefghijklmnopqrstuvwx"
SECRET_INTERNAL = "SECRET-internal-notes password=hunter2"


class _Client:
    host = CLIENT_IP


class _Request:
    client = _Client()


@pytest.fixture
def routes(monkeypatch):
    """Composed router with host/gate neutralised for direct handler calls."""
    router = AdminUsersRouter()
    for module in (management, lifecycle):
        monkeypatch.setattr(module, "check_host_restriction", lambda request: None)
        monkeypatch.setattr(
            module, "require_admin_permission", lambda request, perm: ADMIN_ID
        )
    return router


@pytest.fixture
def sink(monkeypatch):
    """Capture the arguments every fixed route hands to log_admin_mutation."""
    seen = []

    def fake_sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.append(
            {
                "request": request,
                "admin_id": admin_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "details": details,
            }
        )
        return True

    monkeypatch.setattr(management, "log_admin_mutation", fake_sink)
    monkeypatch.setattr(lifecycle, "log_admin_mutation", fake_sink)
    return seen


def _assert_row(row, action, target_type, target_id):
    assert row["admin_id"] == ADMIN_ID
    assert row["action"] == action
    assert row["target_type"] == target_type
    assert row["target_id"] == target_id
    assert row["request"].client.host == CLIENT_IP


def test_storage_override_writes_audit_without_note(monkeypatch, routes, sink):
    class _QuotaManager:
        def set_override(self, uid, **kwargs):
            self.kwargs = kwargs
            return {"limit_bytes": kwargs["limit_bytes"], "unlimited": False}

    manager = _QuotaManager()
    monkeypatch.setattr("src.core.storage_quota.get_manager", lambda db: manager)
    monkeypatch.setattr(api, "get_db", lambda: object())

    result = asyncio.run(
        routes.update_user_storage(
            _Request(),
            str(USER_ID),
            {"limit_bytes": 1024, "note": SECRET_NOTE},
        )
    )

    assert result["success"] is True
    assert manager.kwargs["note"] == SECRET_NOTE
    assert len(sink) == 1
    _assert_row(sink[0], "user.storage.update", "user", USER_ID)
    assert sink[0]["details"] == {"unlimited": False, "limit_bytes": 1024}
    blob = json.dumps(sink[0]["details"])
    assert SECRET_NOTE not in blob
    assert "sk-abcdefghijklmnopqrstuvwx" not in blob


def test_storage_clear_writes_audit(monkeypatch, routes, sink):
    class _QuotaManager:
        def clear_override(self, uid, include_override=False):
            return {"override": None}

    monkeypatch.setattr(
        "src.core.storage_quota.get_manager", lambda db: _QuotaManager()
    )
    monkeypatch.setattr(api, "get_db", lambda: object())

    asyncio.run(routes.update_user_storage(_Request(), str(USER_ID), {"clear": True}))

    assert len(sink) == 1
    _assert_row(sink[0], "user.storage.update", "user", USER_ID)
    assert sink[0]["details"] == {"cleared": True}


def test_badge_add_and_remove_write_audit(monkeypatch, routes, sink):
    monkeypatch.setattr(
        management.admin, "add_user_badge", lambda uid, badge, admin_id: ["vip"]
    )
    monkeypatch.setattr(
        management.admin, "remove_user_badge", lambda uid, badge, admin_id: []
    )

    asyncio.run(routes.add_user_badge(_Request(), str(USER_ID), "vip"))
    asyncio.run(routes.remove_user_badge(_Request(), str(USER_ID), "vip"))

    assert [row["action"] for row in sink] == ["user.badge.add", "user.badge.remove"]
    for row in sink:
        _assert_row(row, row["action"], "user", USER_ID)
        assert row["details"] == {"badge": "vip"}


def test_notes_update_writes_audit_without_notes_body(monkeypatch, routes, sink):
    saved = []
    monkeypatch.setattr(
        management.admin,
        "save_user_notes",
        lambda uid, notes, admin_id: saved.append((uid, notes, admin_id)),
    )

    asyncio.run(
        routes.update_user_notes(
            _Request(), str(USER_ID), UserNotesUpdate(notes=SECRET_INTERNAL)
        )
    )

    assert saved == [(USER_ID, SECRET_INTERNAL, ADMIN_ID)]
    assert len(sink) == 1
    _assert_row(sink[0], "user.notes.update", "user", USER_ID)
    assert sink[0]["details"] is None
    blob = json.dumps(sink[0]["details"])
    assert SECRET_INTERNAL not in blob
    assert "hunter2" not in blob


def test_deletion_cancel_and_delay_write_audit(monkeypatch, routes, sink):
    calls = []
    auth = SimpleNamespace(
        cancel_account_deletion=lambda uid, admin_id=None: calls.append(
            ("cancel", uid, admin_id)
        ),
        delay_account_deletion=lambda uid, deletion_at, admin_id=None: calls.append(
            ("delay", uid, deletion_at, admin_id)
        ),
    )
    monkeypatch.setattr(api, "get_auth", lambda: auth)
    future = int(time.time()) + 3600

    asyncio.run(routes.admin_cancel_account_deletion(_Request(), str(USER_ID)))
    asyncio.run(routes.admin_delay_account_deletion(_Request(), str(USER_ID), future))

    assert calls == [
        ("cancel", USER_ID, ADMIN_ID),
        ("delay", USER_ID, future, ADMIN_ID),
    ]
    assert [row["action"] for row in sink] == [
        "user.deletion.cancel",
        "user.deletion.delay",
    ]
    for row in sink:
        _assert_row(row, row["action"], "user", USER_ID)
    assert sink[1]["details"] == {"deletion_at": future}
