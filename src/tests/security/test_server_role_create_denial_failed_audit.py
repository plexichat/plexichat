"""A refused server-role creation must leave a failed forced-DB audit row.

``RoleCrudMixin.create_role`` refused a caller without ``roles.manage``, or a
role editor trying to grant a permission it does not itself hold, with a bare
``PermissionDeniedError`` and no audit row. The success path writes a
``ROLE_CREATE`` row to ``srv_audit_log``, so the privilege-laundering refusal
was invisible in the operator trail. Each refusal now emits one failed
``server_role.create`` row through the forced admin audit sink with a single
fixed reason: no permission name, role name, payload or raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_server_role_create_denial_failed_audit.py
"""

from unittest.mock import patch

import pytest

from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS
from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.handlers.roles.crud import RoleCrudMixin

pytestmark = pytest.mark.unit

ACTION = "server_role.create"
REASON = "role_creation_denied"
SECRET_PERMISSION = "members.ban"
ROLE_NAME = "escalation-role"
SERVER_ID = 123
ACTOR_ID = 7


class _Manager:
    _config = {}

    def require_permission(self, user_id, server_id, permission):
        return None


class _NoPermissionManager(_Manager):
    def require_permission(self, user_id, server_id, permission):
        raise PermissionDeniedError("Missing roles.manage", permission)


class _Stub(RoleCrudMixin):
    def __init__(self, manager=None):
        self.manager = manager or _Manager()
        self.db = object()

    def get_permissions(self, user_id, server_id, channel_id=None):
        # The actor holds no permissions, so granting a truthy scope must be
        # refused by the real check_permissions_grantable() boundary.
        return {}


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
        f"a refused role creation must emit exactly one failed audit row, got {seen!r}"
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
    assert SECRET_PERMISSION not in serialised
    assert ROLE_NAME not in serialised


def test_unheld_permission_grant_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub()
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.create_role(
                ACTOR_ID,
                SERVER_ID,
                ROLE_NAME,
                permissions={SECRET_PERMISSION: True},
            )
    _assert_failed_row(seen)


def test_missing_manage_permission_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub(_NoPermissionManager())
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.create_role(ACTOR_ID, SERVER_ID, ROLE_NAME, permissions=None)
    _assert_failed_row(seen)


def test_failed_role_create_action_is_forced_to_db():
    # A refused role creation is a privilege mutation: the row must stay in
    # the queryable DB audit table even under file-only configuration.
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
