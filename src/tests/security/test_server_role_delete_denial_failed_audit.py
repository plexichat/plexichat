"""A refused server-role deletion must leave a failed forced-DB audit row.

``RoleCrudMixin.delete_role`` refused a caller without ``roles.manage``, a
non-owner at/above the target role's rank, or a caller deleting the default
role with a bare exception (HTTP 403/400) and no audit row, while the success
path writes a ``ROLE_DELETE`` row to ``srv_audit_log``. Each refusal now emits
one failed ``server_role.delete`` row through the forced admin audit sink with
a single fixed reason: no permission name, role name, payload or raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_server_role_delete_denial_failed_audit.py
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS
from src.core.servers.exceptions import (
    DefaultRoleError,
    PermissionDeniedError,
    RoleHierarchyError,
)
from src.core.servers.handlers.roles.crud import RoleCrudMixin

pytestmark = pytest.mark.unit

ACTION = "server_role.delete"
REASON = "role_delete_denied"
SECRET_ROLE_NAME = "escalation-role-should-not-leak"
SERVER_ID = 123
ROLE_ID = 555
ACTOR_ID = 7


class _Manager:
    _config = {}

    def require_permission(self, user_id, server_id, permission):
        return None

    def _get_member_role_rows(self, server_id, user_id, member=None):
        return []

    def get_server(self, server_id, user_id):
        # A non-int owner_id grants no owner authority (fail closed).
        return SimpleNamespace(owner_id=None)


class _NoPermissionManager(_Manager):
    def require_permission(self, user_id, server_id, permission):
        raise PermissionDeniedError("Missing roles.manage", permission)


class _Stub(RoleCrudMixin):
    def __init__(self, manager=None, role=None):
        self.manager = manager or _Manager()
        self.db = object()
        self._role = (
            role
            if role is not None
            else SimpleNamespace(
                id=ROLE_ID,
                server_id=SERVER_ID,
                name=SECRET_ROLE_NAME,
                is_default=False,
                position=1,
            )
        )

    def get_role(self, role_id, user_id):
        return self._role


def _sink():
    seen = []

    def _log(
        db,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        seen.append(
            (
                db,
                admin_id,
                action,
                status,
                target_type,
                target_id,
                details,
                ip_address,
                user_agent,
            )
        )

    return seen, _log


def _assert_failed_row(seen):
    assert len(seen) == 1, (
        f"a refused role deletion must emit exactly one failed audit row, got {seen!r}"
    )
    db, admin_id, action, status, target_type, target_id, details, ip, ua = seen[0]
    assert (admin_id, action, status, target_type, target_id) == (
        ACTOR_ID,
        ACTION,
        "failed",
        "server_role",
        SERVER_ID,
    )
    assert details == {"reason": REASON}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_ROLE_NAME not in serialised


def test_missing_manage_permission_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub(_NoPermissionManager())
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.delete_role(ACTOR_ID, ROLE_ID)
    _assert_failed_row(seen)


def test_default_role_delete_emits_failed_audit():
    seen, sink = _sink()
    role = SimpleNamespace(
        id=ROLE_ID,
        server_id=SERVER_ID,
        name=SECRET_ROLE_NAME,
        is_default=True,
        position=1,
    )
    stub = _Stub(role=role)
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(DefaultRoleError):
            stub.delete_role(ACTOR_ID, ROLE_ID)
    _assert_failed_row(seen)


def test_hierarchy_denial_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub()
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(RoleHierarchyError):
            stub.delete_role(ACTOR_ID, ROLE_ID)
    _assert_failed_row(seen)


def test_failed_role_delete_action_is_forced_to_db():
    # A refused role deletion is a managed write refusal: the row must stay
    # in the queryable DB audit table even under file-only configuration.
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
