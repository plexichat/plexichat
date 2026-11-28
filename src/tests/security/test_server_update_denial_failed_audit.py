"""A refused server-settings update must leave a failed forced-DB audit row.

``ServerOpsMixin.update_server`` refused a caller without ``server.manage``
(server scope) with a bare ``PermissionDeniedError`` (HTTP 403) and no audit
row, while the success path writes a ``SERVER_UPDATE`` row to ``srv_audit_log``.
The refusal now emits one failed ``server.update`` row through the forced admin
audit sink with a single fixed reason: no submitted server name, description,
icon URL, changes payload or raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_server_update_denial_failed_audit.py
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS
from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.manager.server_ops import ServerOpsMixin

pytestmark = pytest.mark.unit

ACTION = "server.update"
REASON = "server_update_denied"
SECRET_NAME = "secret-server-name-must-not-leak"
SECRET_DESCRIPTION = "secret-description-must-not-leak"
SERVER_ID = 123
ACTOR_ID = 7


class _Stub(ServerOpsMixin):
    def __init__(self, deny=True):
        # Bypass ServerManager.__init__ (which wires DB, caches and handlers).
        self._db = object()
        self._deny = deny

    def get_server(self, server_id, user_id):
        return SimpleNamespace(id=server_id, name="original")

    def require_permission(self, user_id, server_id, permission, channel_id=None):
        if self._deny:
            raise PermissionDeniedError("Missing server.manage", permission)
        return None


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
        "a refused server-settings update must emit exactly one failed "
        f"audit row, got {seen!r}"
    )
    db, admin_id, action, status, target_type, target_id, details, ip, ua = seen[0]
    assert (admin_id, action, status, target_type, target_id) == (
        ACTOR_ID,
        ACTION,
        "failed",
        "server",
        SERVER_ID,
    )
    assert details == {"reason": REASON}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_NAME not in serialised
    assert SECRET_DESCRIPTION not in serialised


def test_missing_manage_permission_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub(deny=True)
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.update_server(
                ACTOR_ID, SERVER_ID, name=SECRET_NAME, description=SECRET_DESCRIPTION
            )
    _assert_failed_row(seen)


def test_failed_server_update_action_is_forced_to_db():
    # A refused server-settings update is a managed write refusal: the row
    # must stay in the queryable DB audit table even under file-only config.
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
