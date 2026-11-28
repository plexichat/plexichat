"""SEC-ZB430 regression: pool-health reads require a concrete DB read scope.

GET /admin/database/pool-health returns the raw ``db.get_pool_stats()`` dict,
which embeds internal DB locators (PostgreSQL host/port/dbname, SQLite path)
and connection metadata. It was gated only on the generic ``maintenance``
scope, so any admin with maintenance rights could enumerate those details.
The handler now requires the dedicated, delegable ``admin.database.read``
scope before any pool data is read.
"""

import asyncio
import inspect
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

from src.api.routes.admin import database as database_routes
from src.core.admin.permissions import DELEGABLE_PERMISSIONS, PERMISSION_SCOPES

SCOPE = "admin.database.read"

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _request() -> Request:
    # The handlers only pass this through to the (patched) auth helpers.
    return cast(Request, SimpleNamespace())


class _NoTouchDB:
    """DB stub that explodes if pool data is read before the gate."""

    def get_pool_stats(self):
        raise AssertionError("pool data read before scope gate")


class _GatePassed(BaseException):
    """Marker proving the gate was passed and data access was reached."""


class _SentinelDB:
    """DB stub that raises a marker as soon as data access begins."""

    def get_pool_stats(self):
        raise _GatePassed("get_pool_stats")


def test_scope_is_declared_and_delegable():
    assert SCOPE in PERMISSION_SCOPES
    assert SCOPE in DELEGABLE_PERMISSIONS


def test_pool_health_handler_declares_concrete_scope():
    """Pin the gate so a future refactor cannot silently drop the scope."""
    source = inspect.getsource(database_routes.get_db_pool_health)
    assert f'require_admin_permission(request, "{SCOPE}")' in source
    assert 'require_admin_permission(request, "maintenance")' not in source


def test_narrow_admin_is_denied_before_any_pool_data_read(monkeypatch):
    """A valid admin token with only maintenance is refused before any read."""
    calls = []

    def _deny(request, permission):
        calls.append(permission)
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    monkeypatch.setattr(database_routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(database_routes, "require_admin_permission", _deny)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(database_routes.get_db_pool_health(_request()))
    assert exc.value.status_code == 403
    assert calls == [SCOPE]


def test_scoped_admin_reaches_data_layer(monkeypatch):
    """A correctly scoped admin gets past the gate to the data layer."""
    calls = []

    def _allow(request, permission):
        calls.append(permission)
        return 7

    monkeypatch.setattr(database_routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(database_routes, "require_admin_permission", _allow)
    monkeypatch.setattr(database_routes.api, "get_db", lambda: _SentinelDB())

    with pytest.raises(_GatePassed):
        asyncio.run(database_routes.get_db_pool_health(_request()))
    assert calls == [SCOPE]
