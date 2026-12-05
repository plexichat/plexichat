"""A refused server-role assignment must leave a failed forced-DB audit row.

``RoleAssignmentMixin.assign_role`` refused a caller without
``members.manage_roles`` (and a caller trying to hand out a permission it does
not itself hold) with a silent exception, while the success path writes a
``MEMBER_ROLE_ADD`` row. The 403 refusal was therefore invisible in the
operator trail. Each refusal now emits one failed ``server_role.assign`` row
through the forced admin audit sink with a single fixed reason: never a
permission name, role id/payload, member name or raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_server_role_assign_denial_failed_audit.py
"""

from unittest.mock import patch

import pytest

from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS
from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.handlers.roles.assignments import RoleAssignmentMixin

pytestmark = pytest.mark.unit

ACTION = "server_role.assign"
REASON = "role_assign_denied"
SECRET_PERMISSION = "admin.license.manage"
ROLE_NAME = "escalation-role"
SERVER_ID = 123
MEMBER_ID = 7
ACTOR_ID = 5
CLIENT_IP = "203.0.113.9"


class _Manager:
    def require_permission(self, user_id, server_id, permission):
        return None


class _NoPermissionManager(_Manager):
    def require_permission(self, user_id, server_id, permission):
        raise PermissionDeniedError("Missing members.manage_roles", permission)


class _Stub(RoleAssignmentMixin):
    def __init__(self, manager=None):
        self.manager = manager or _Manager()
        self.db = object()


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
        "a refused role assignment must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    db, admin_id, action, status, target_type, target_id, details, ip, ua = seen[0]
    assert db is not None
    assert (admin_id, action, status, target_type, target_id) == (
        ACTOR_ID,
        ACTION,
        "failed",
        "member",
        MEMBER_ID,
    )
    assert details == {"reason": REASON}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_PERMISSION not in serialised
    assert ROLE_NAME not in serialised
    assert CLIENT_IP not in serialised


def test_permission_denial_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub(_NoPermissionManager())
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.assign_role(ACTOR_ID, SERVER_ID, MEMBER_ID, 9)
    _assert_failed_row(seen)


def test_failed_audit_write_does_not_mask_the_denial():
    def _raising_sink(*args, **kwargs):
        raise RuntimeError("audit sink is down")

    stub = _Stub(_NoPermissionManager())
    with patch("src.core.admin.permissions.log_admin_action", _raising_sink):
        with pytest.raises(PermissionDeniedError):
            stub.assign_role(ACTOR_ID, SERVER_ID, MEMBER_ID, 9)


def test_denied_role_assign_action_is_forced_to_db():
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
