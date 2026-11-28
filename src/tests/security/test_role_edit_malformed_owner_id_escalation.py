"""Regression: a malformed server owner id must not grant role-edit authority.

``role_edit_decision`` lets the server owner skip both the capability and the
rank gate, and ``get_permissions`` hands the owner every server permission.
Both paths originally accepted a TEXT/REAL-affinity ``srv_servers.owner_id``
that merely *coerced* to the actor's id (``"5"`` for user 5), so a low-ranked
member could edit roles above its rank and grant scopes it did not hold.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import RoleHierarchyError
from src.core.servers.handlers.roles.crud import RoleCrudMixin
from src.core.servers.handlers.roles.permissions import RolePermissionMixin


ACTOR_ID = 5
OWNER_ID_TEXT = "5"  # TEXT-affinity column returns the owner id as a string


class _Role:
    def __init__(self):
        self.id = 1
        self.server_id = 10
        self.name = "high role"
        self.description = ""
        self.color = None
        self.hoist = False
        self.mentionable = False
        self.is_default = False
        self.position = 20  # far above the actor's rank (2)
        self.permissions = {}


class _Cursor:
    rowcount = 1


class _DB:
    def fetch_one(self, sql, params=()):
        return {"owner_id": OWNER_ID_TEXT}

    def begin_transaction(self):
        pass

    def execute(self, sql, params=()):
        return _Cursor()

    def commit(self):
        pass

    def rollback(self):
        pass


def _crud_handler():
    role = _Role()
    server = SimpleNamespace(owner_id=OWNER_ID_TEXT)
    manager = SimpleNamespace(
        require_permission=lambda *a, **k: None,
        get_server=lambda server_id, user_id: server,
        _get_member_role_rows=lambda server_id, user_id: [{"position": 2}],
        _log_audit=lambda *a, **k: None,
    )
    handler = SimpleNamespace(manager=manager, db=_DB())
    handler.get_role = lambda role_id, user_id: role
    handler.get_permissions = lambda user_id, server_id: {"roles.manage": True}
    return handler


def test_malformed_owner_id_cannot_edit_role_above_rank():
    """A coercible owner id must not make a low-ranked editor an owner."""
    handler = _crud_handler()
    with pytest.raises(RoleHierarchyError):
        RoleCrudMixin.update_role(handler, ACTOR_ID, 1, name="renamed")


def test_malformed_owner_id_does_not_grant_full_permission_set():
    """A coercible owner id must not hand the actor every server permission."""

    class _Mgr:
        _permission_cache_prefix = "perm:"
        _server_owner_cache_prefix = "srv_owner:"

        def _cache_get(self, prefix, key):
            return None

        def _cache_set(self, prefix, key, value):
            pass

        def _get_member_role_rows(self, server_id, user_id):
            return []

        def get_member(self, server_id, user_id):
            return None

    class _DB2:
        def fetch_one(self, sql, params=()):
            if "srv_servers" in sql:
                return {"owner_id": OWNER_ID_TEXT}
            return None

    handler = SimpleNamespace(manager=_Mgr(), db=_DB2())
    perms = RolePermissionMixin.get_permissions(handler, ACTOR_ID, 10)
    assert not perms.get("administrator")
    assert not perms.get("messages.delete_others")
