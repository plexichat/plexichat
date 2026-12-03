"""Regression: non-admin server role reads redact stored free text.

``GET /servers/{server_id}/roles`` is a server-role-manager facing list read (not
an instance-admin API). It builds each ``RoleResponse`` with ``name=r.name``
straight from the stored ``srv_roles`` row. Write-time ``UIText`` validation only
guards newly written rows; a legacy row carrying a pasted credential is echoed
verbatim to every caller of the role list. Pin read-time ``redact_secrets`` on
that field so a canary never leaks through the non-admin role read surface.
"""

from __future__ import annotations

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api as api
import src.core.database.cache.decorators as decorators
from src.api.middleware.authentication import get_current_user
from src.api.routes.servers import roles as roles_routes
from src.core.database.cache.base import mem_cache_clear_pattern

pytestmark = [pytest.mark.unit, pytest.mark.security]

_SECRET = "s3cr3t-do-not-leak-role-name"
_CANARY_NAME = f"Ops password={_SECRET}"


class _TokenInfo:
    def __init__(self, user_id: int) -> None:
        self.user_id = user_id
        self.token_type = "user"
        self.account_id = user_id


class _Role:
    id = 777
    name = _CANARY_NAME
    color = None
    position = 1
    permissions = {}
    hoist = False
    mentionable = False
    is_default = False


class _Servers:
    def require_permission(self, user_id, server_id, permission) -> None:
        return None

    def get_roles(self, user_id, server_id):
        return [_Role()]


@pytest.fixture
def roles_client(monkeypatch):
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)
    mem_cache_clear_pattern("*")
    app = FastAPI()
    app.include_router(roles_routes.router)
    app.dependency_overrides[get_current_user] = lambda: _TokenInfo(7)
    with TestClient(app) as client:
        try:
            yield client
        finally:
            mem_cache_clear_pattern("*")


def test_server_role_list_redacts_stored_secret_at_read_time(roles_client):
    assert _SECRET in _CANARY_NAME  # non-vacuity

    response = roles_client.get("/123/roles")
    assert response.status_code == 200, response.text
    roles = response.json()
    assert len(roles) == 1  # the row really came back (not vacuous)
    serialized = json.dumps(roles)
    assert _SECRET not in serialized, serialized
    assert "Ops password=" in roles[0]["name"]
    assert "[REDACTED]" in roles[0]["name"]
