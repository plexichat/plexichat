"""Regression: admin role reads redact stored free text on read.

``_serialize_role_row`` in ``src/api/routes/admin/roles.py`` serves the stored
``admin_roles.name`` and ``admin_roles.description`` straight from the row. Both
the role catalog (``GET /admin/roles``) and the single-role read
(``GET /admin/roles/{id}``) funnel through it, and ``get_admin_roles`` builds the
same two fields inline. Write-time scrubbing only protects rows written after it
landed; a historically-unredacted row can still carry a pasted credential in a
role name or description. Pin read-time ``redact_secrets`` on those two fields so
a canary secret never reaches any of these admin responses.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.api as api
from src.api.routes.admin import roles as roles_routes
from src.core.admin import read_cache

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches; it
# makes the fixture genuinely leaky rather than relying on a bare random string.
_NAME_CANARY = f"Ops password={_SECRET}"
_DESCRIPTION_CANARY = f"Reviewers token={_SECRET}"

_TEXT_FIELDS = ("name", "description")


def _role_row():
    return {
        "id": 9001,
        "name": _NAME_CANARY,
        "description": _DESCRIPTION_CANARY,
        "permissions": '{"admin.roles": true}',
        "created_at": 1700000000000,
        "created_by": 7,
        "updated_at": None,
        "is_system": 0,
        "assigned_at": 1700000001000,
        "assigned_by": 7,
    }


class _RolesDB:
    def __init__(self, row):
        self._row = dict(row)

    def fetch_all(self, query, params=None):
        return [dict(self._row)]

    def fetch_one(self, query, params=None):
        return dict(self._row)


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _gate(monkeypatch):
    monkeypatch.setattr(roles_routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(roles_routes, "_require_role_manager", lambda r: 1)
    monkeypatch.setattr(api, "get_db", lambda: _RolesDB(_role_row()))
    read_cache.clear_all()


def test_list_roles_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _role_row()
    # Non-vacuity: the row really carries the canary in the exact free-text
    # columns this endpoint serves, in a form redact_secrets recognises.
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    _gate(monkeypatch)
    response = asyncio.run(roles_routes.list_roles(_req(), limit=50, offset=0))

    roles = json.loads(response.body)["roles"]
    assert len(roles) == 1  # the row really came back (not vacuous)
    serialized = json.dumps(roles)
    assert _SECRET not in serialized, serialized
    assert roles[0]["id"] == "9001"
    # Non-secret shape/values survive the scrub.
    assert "Ops password=" in roles[0]["name"]
    assert "Reviewers token=" in roles[0]["description"]


def test_get_role_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _role_row()
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    _gate(monkeypatch)
    role = asyncio.run(roles_routes.get_role(_req(), 9001))

    assert role["id"] == "9001"  # the row really came back (not vacuous)
    serialized = json.dumps(role)
    assert _SECRET not in serialized, serialized
    assert "Ops password=" in role["name"]
    assert "Reviewers token=" in role["description"]


def test_get_admin_roles_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _role_row()
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    _gate(monkeypatch)
    response = asyncio.run(
        roles_routes.get_admin_roles(_req(), 7, limit=50, offset=0)
    )

    roles = json.loads(response.body)["roles"]
    assert len(roles) == 1  # the row really came back (not vacuous)
    serialized = json.dumps(roles)
    assert _SECRET not in serialized, serialized
    assert "Ops password=" in roles[0]["name"]
    assert "Reviewers token=" in roles[0]["description"]


def test_admin_role_reads_route_through_redacting_serializer():
    """Structural ratchet: every role read must keep scrubbing the text fields."""
    serializer = inspect.getsource(roles_routes._serialize_role_row)
    assert "redact_secrets" in serializer
    assert "_ROLE_TEXT_FIELDS" in serializer
    assert set(roles_routes._ROLE_TEXT_FIELDS) == set(_TEXT_FIELDS)
    assert "_render_role_catalog" in inspect.getsource(roles_routes.list_roles)
    assert "_serialize_role_row" in inspect.getsource(roles_routes._render_role_catalog)
    assert "_serialize_role_row" in inspect.getsource(roles_routes.get_role)
    admin_roles_render = inspect.getsource(roles_routes.get_admin_roles)
    assert "redact_secrets" in admin_roles_render
    assert "_ROLE_TEXT_FIELDS" in admin_roles_render
