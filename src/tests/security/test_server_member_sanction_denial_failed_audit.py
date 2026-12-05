"""A refused member kick/ban must leave a failed forced-DB audit row.

MemberCrudMixin.kick_member and MemberBanMixin.ban_member used to reject a
caller without ``members.kick`` / ``members.ban`` by raising a bare
PermissionDeniedError (HTTP 403) with NO audit row, while the success path
writes a MEMBER_KICK / MEMBER_BAN row. The refusal is now emitted through the
forced admin audit sink with a single fixed reason code: never the caller's
kick/ban reason, a member name or a raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_server_member_sanction_denial_failed_audit.py
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS
from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.handlers.members.bans import MemberBanMixin
from src.core.servers.handlers.members.crud import MemberCrudMixin

pytestmark = pytest.mark.unit

SERVER_ID = 123
MEMBER_ID = 456
ACTOR_ID = 7
SECRET_REASON = "secret-internal-sanction-note-must-not-leak"

KICK_ACTION = "server_member.kick"
BAN_ACTION = "server_member.ban"


class _Manager:
    def get_server(self, server_id, user_id):
        return SimpleNamespace(owner_id=999)

    def require_permission(self, user_id, server_id, permission):
        return None


class _DenyManager(_Manager):
    def require_permission(self, user_id, server_id, permission):
        raise PermissionDeniedError("Missing sanction permission", permission)


class _KickStub(MemberCrudMixin):
    def __init__(self, manager):
        self.manager = manager
        self.db = object()

    def get_member(self, server_id, user_id):
        return SimpleNamespace(id=MEMBER_ID)


class _BanStub(MemberBanMixin):
    def __init__(self, manager):
        self.manager = manager
        self.db = object()

    def get_member(self, server_id, user_id):
        return SimpleNamespace(id=MEMBER_ID)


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


def _assert_failed_row(seen, action, reason):
    assert len(seen) == 1, (
        "a refused member sanction must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    db, admin_id, act, status, target_type, target_id, details, ip, ua = seen[0]
    assert (admin_id, act, status, target_type, target_id) == (
        ACTOR_ID,
        action,
        "failed",
        "member",
        MEMBER_ID,
    )
    assert details == {"reason": reason}
    assert ip is None and ua is None
    assert SECRET_REASON not in repr(seen)


def test_kick_denial_emits_failed_audit():
    seen, sink = _sink()
    stub = _KickStub(_DenyManager())
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.kick_member(ACTOR_ID, SERVER_ID, MEMBER_ID, reason=SECRET_REASON)
    _assert_failed_row(seen, KICK_ACTION, "member_kick_denied")


def test_ban_denial_emits_failed_audit():
    seen, sink = _sink()
    stub = _BanStub(_DenyManager())
    with patch("src.core.admin.permissions.log_admin_action", sink):
        with pytest.raises(PermissionDeniedError):
            stub.ban_member(ACTOR_ID, SERVER_ID, MEMBER_ID, reason=SECRET_REASON)
    _assert_failed_row(seen, BAN_ACTION, "member_ban_denied")


def test_sanction_denial_actions_are_forced_to_db():
    # A refused sanction is a managed write refusal: the row must stay in the
    # queryable DB audit table even under file-only audit configuration.
    assert KICK_ACTION in PRIVILEGE_MUTATING_ACTIONS
    assert BAN_ACTION in PRIVILEGE_MUTATING_ACTIONS
