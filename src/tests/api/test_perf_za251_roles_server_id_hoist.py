"""PERF-ZA251: the role listing builds the server snowflake once, not per row.

``get_server_roles`` used to call ``SnowflakeID(sid)`` inside its list
comprehension, so a server with N roles performed N redundant validated
snowflake constructions for an id identical on every row. The value is now
built once before the comprehension and reused. Assertions are scalar:
constructor call counts and byte-for-byte response equality.
"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import src.api as api
from src.api.middleware.authentication import get_current_user
from src.api.routes.servers import roles as roles_routes
from src.api.schemas.common import SnowflakeID
from src.core.database.cache.base import mem_cache_clear_pattern

pytestmark = [pytest.mark.unit, pytest.mark.api]

SERVER_ID = 123
ROLE_COUNT = 5


class _TokenInfo:
    def __init__(self, user_id):
        self.user_id = user_id
        self.token_type = "user"
        self.account_id = user_id


class _Role:
    def __init__(self, rid):
        self.id = rid
        self.name = f"role-{rid}"
        self.color = None
        self.position = rid
        self.permissions = {}
        self.hoist = False
        self.mentionable = False
        self.is_default = False


class _FakeServers:
    def require_permission(self, user_id, server_id, permission):
        return None

    def get_roles(self, user_id, server_id):
        return [_Role(1000 + i) for i in range(ROLE_COUNT)]


@pytest.fixture
def roles_client(monkeypatch):
    import src.core.database.cache.decorators as decorators

    monkeypatch.setattr(api, "get_servers", lambda: _FakeServers())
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


def test_server_snowflake_built_once_for_the_role_listing(roles_client, monkeypatch):
    mem_cache_clear_pattern("*")
    baseline = roles_client.get(f"/{SERVER_ID}/roles")
    assert baseline.status_code == 200, baseline.text
    baseline_bytes = baseline.content

    calls = []

    def counting(value):
        calls.append(value)
        return SnowflakeID(value)

    monkeypatch.setattr(roles_routes, "SnowflakeID", counting)
    mem_cache_clear_pattern("*")
    response = roles_client.get(f"/{SERVER_ID}/roles")
    assert response.status_code == 200, response.text

    # N role ids plus exactly one shared server id (not 2N constructions).
    assert len(calls) == ROLE_COUNT + 1, calls
    assert sum(1 for value in calls if value == SERVER_ID) == 1, calls
    assert response.content == baseline_bytes, "response bytes changed"
    assert response.json() == [
        {
            "id": str(1000 + i),
            "server_id": str(SERVER_ID),
            "name": f"role-{1000 + i}",
            "color": None,
            "position": 1000 + i,
            "permissions": {},
            "hoist": False,
            "mentionable": False,
            "is_default": False,
        }
        for i in range(ROLE_COUNT)
    ]
