"""Role settings routes must bind ``{role_id}`` to the ``{server_id}`` in the URL.

``PATCH``/``DELETE /servers/{server_id}/roles/{role_id}`` authorize
``roles.manage`` against the server in the path, but the core
``update_role``/``delete_role`` primitives take only a role id and re-authorize
against the *role's* server.  A caller who manages roles in two servers could
therefore pass server A in the path and a role owned by server B: the mutation
is legal in B, but the handler then labels the result with A's id and emits
``GUILD_ROLE_UPDATE``/``GUILD_ROLE_DELETE`` for A carrying B's role object
(name, colour, permission bitmask) to every member of A, and A's client role
cache is poisoned with a role that does not exist there.

These are scalar assertions: status code, whether the core mutator ran, and
which server the emitted event names.
"""

import asyncio

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.servers import roles as roles_routes

pytestmark = [pytest.mark.unit, pytest.mark.security]

SERVER_A = 111
SERVER_B = 222
ROLE_ID = 3333


class _Token:
    def __init__(self, user_id=7):
        self.user_id = user_id
        self.token_type = "user"
        self.account_id = user_id


class _Role:
    def __init__(self, rid, server_id, name="role"):
        self.id = rid
        self.server_id = server_id
        self.name = name
        self.color = None
        self.position = 1
        self.permissions = {}
        self.hoist = False
        self.mentionable = False
        self.is_default = False


class _Body:
    def model_dump(self, exclude_unset=True):
        return {"name": "renamed"}


class _Servers:
    def __init__(self, role):
        self.role = role
        self.updated = []
        self.deleted = []

    def require_permission(self, user_id, server_id, permission):
        return None

    def get_role(self, role_id, user_id):
        return self.role

    def update_role(self, user_id, role_id, **kwargs):
        self.updated.append((role_id, kwargs))
        return self.role

    def delete_role(self, user_id, role_id):
        self.deleted.append(role_id)
        return True


def _patch(monkeypatch, servers, events):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(roles_routes, "_invalidate_roles_listing_cache", lambda: None)
    monkeypatch.setattr(
        roles_routes,
        "emit_guild_role_update",
        lambda sid, role: events.append(("update", sid, role)),
    )
    monkeypatch.setattr(
        roles_routes,
        "emit_guild_role_delete",
        lambda sid, rid: events.append(("delete", sid, rid)),
    )


def test_update_role_rejects_role_owned_by_another_server(monkeypatch):
    servers = _Servers(_Role(ROLE_ID, SERVER_B))
    events = []
    _patch(monkeypatch, servers, events)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            roles_routes.update_role(
                str(SERVER_A), str(ROLE_ID), _Body(), _Token()
            )
        )

    assert exc.value.status_code == 404
    assert servers.updated == []
    assert events == []


def test_delete_role_rejects_role_owned_by_another_server(monkeypatch):
    servers = _Servers(_Role(ROLE_ID, SERVER_B))
    events = []
    _patch(monkeypatch, servers, events)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(roles_routes.delete_role(str(SERVER_A), str(ROLE_ID), _Token()))

    assert exc.value.status_code == 404
    assert servers.deleted == []
    assert events == []


def test_update_role_accepts_role_owned_by_path_server(monkeypatch):
    servers = _Servers(_Role(ROLE_ID, SERVER_A))
    events = []
    _patch(monkeypatch, servers, events)

    response = asyncio.run(
        roles_routes.update_role(str(SERVER_A), str(ROLE_ID), _Body(), _Token())
    )

    assert int(response.server_id) == SERVER_A
    assert servers.updated == [(ROLE_ID, {"name": "renamed"})]
    assert [(kind, sid) for kind, sid, *_ in events] == [("update", SERVER_A)]


def test_update_role_fails_closed_on_malformed_role_server_id(monkeypatch):
    servers = _Servers(_Role(ROLE_ID, "not-a-snowflake"))
    events = []
    _patch(monkeypatch, servers, events)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            roles_routes.update_role(
                str(SERVER_A), str(ROLE_ID), _Body(), _Token()
            )
        )

    assert exc.value.status_code == 404
    assert servers.updated == []
