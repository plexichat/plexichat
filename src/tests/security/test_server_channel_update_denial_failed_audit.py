"""A refused channel-settings update must leave a failed forced-DB audit row.

``ChannelHandler.update_channel`` refused a caller without ``channels.manage``
(server scope) with a bare ``PermissionDeniedError`` and no audit row. The
success path writes a ``CHANNEL_UPDATE`` row to ``srv_audit_log``, so the
authorization refusal was invisible in the operator trail. The refusal now
emits one failed ``server_channel.update`` row through the forced admin audit
sink with a single fixed reason: no channel name, topic, payload or raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_server_channel_update_denial_failed_audit.py
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS
from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.handlers.channel_handler import ChannelHandler

pytestmark = pytest.mark.unit

ACTION = "server_channel.update"
REASON = "channel_update_denied"
SECRET_TOPIC = "secret-topic-must-not-leak"
SERVER_ID = 123
CHANNEL_ID = 456
ACTOR_ID = 7


class _Manager:
    _config = {}

    def get_channel(self, channel_id, user_id):
        return SimpleNamespace(server_id=SERVER_ID)

    def require_permission(self, user_id, server_id, permission):
        return None


class _NoPermissionManager(_Manager):
    def require_permission(self, user_id, server_id, permission):
        raise PermissionDeniedError("Missing channels.manage", permission)


class _Stub(ChannelHandler):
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
        "a refused channel-settings update must emit exactly one failed "
        f"audit row, got {seen!r}"
    )
    db, admin_id, action, status, target_type, target_id, details, ip, ua = seen[0]
    assert (admin_id, action, status, target_type, target_id) == (
        ACTOR_ID,
        ACTION,
        "failed",
        "server_channel",
        SERVER_ID,
    )
    assert details == {"reason": REASON}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_TOPIC not in serialised


def test_missing_manage_permission_emits_failed_audit():
    seen, sink = _sink()
    stub = _Stub(_NoPermissionManager())
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.update_channel(ACTOR_ID, CHANNEL_ID, topic=SECRET_TOPIC)
    _assert_failed_row(seen)


def test_failed_channel_update_action_is_forced_to_db():
    # A refused channel-settings update is a managed write refusal: the row
    # must stay in the queryable DB audit table even under file-only config.
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
