"""Admin migration apply-all errors must not echo raw exception text.

``MigrationManager.apply_all_pending`` stores ``str(e)`` under ``error`` for a
failed migration. That text can embed SQL fragments, a DSN or an absolute
filesystem path (CWE-209). ``POST /admin/database/migrations/apply-all``
returned that result dict verbatim in a 200 body, which the error middleware's
5xx sanitizer never touches. The detail belongs in the server log; the client
gets a stable, non-sensitive value.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.admin.database as database

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "sqlite3.OperationalError: near SELECT: syntax error in DSN "
    "postgres://svc:Sup3rSecret@internal.example:5432/plexichat "
    "/etc/plexichat/migrations/004_error.py"
)
SAFE = "Migration failed"


class _FakeRequest:
    client = SimpleNamespace(host="127.0.0.1")
    headers = {}


class _FakeManager:
    def __init__(self, result):
        self._result = result

    def apply_all_pending(self, dry_run=False):
        return dict(self._result)


def _call(monkeypatch, result):
    monkeypatch.setattr(database, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(database, "require_admin_permission", lambda request, scope: 7)
    monkeypatch.setattr(database, "require_approved_request", lambda key: None)
    monkeypatch.setattr(
        database,
        "require_destructive_confirmation",
        lambda key, confirmation, dry_run=False: None,
    )
    monkeypatch.setattr(database.api, "get_db", lambda: object())
    monkeypatch.setattr(database, "log_admin_mutation", lambda *a, **k: True)
    monkeypatch.setattr(database, "MigrationManager", lambda db: _FakeManager(result))

    async def _inline(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(database, "run_in_threadpool", _inline)
    return asyncio.run(
        database.apply_all_migrations(_FakeRequest(), dry_run=True, confirmation="yes")
    )


def test_apply_all_migration_error_does_not_echo_raw_exception(monkeypatch):
    body = _call(
        monkeypatch,
        {
            "success": False,
            "applied_count": 0,
            "failed_count": 1,
            "migrations": [
                {
                    "version": "004",
                    "name": "error",
                    "success": False,
                    "error": CANARY,
                }
            ],
        },
    )
    dumped = str(body)
    assert body["migrations"][0]["error"] == SAFE
    assert CANARY not in dumped
    assert "Sup3rSecret" not in dumped
    assert "internal.example" not in dumped
    assert "004_error.py" not in dumped
    assert "sqlite3.OperationalError" not in dumped


def test_apply_all_success_shape_unchanged(monkeypatch):
    original = {
        "success": True,
        "applied_count": 1,
        "failed_count": 0,
        "migrations": [{"version": "004", "name": "error", "success": True}],
    }
    assert _call(monkeypatch, original) == original


def test_apply_all_error_none_keeps_none(monkeypatch):
    body = _call(
        monkeypatch,
        {
            "success": False,
            "migrations": [{"version": "004", "success": False, "error": None}],
        },
    )
    assert body["migrations"][0]["error"] is None
