"""Invite revocation must not derive creator/owner authority from a malformed row.

``MemberInviteMixin.delete_invite`` authorizes a soft-revoke when the caller is
the invite creator (``row['inviter_id'] != user_id`` is False) or the server
owner (``server.owner_id != user_id`` is False); otherwise it requires the
``invites.manage`` permission. Both ids are projected from authoritative DB
rows. The loose ``!=`` let a malformed-but-coercible id (``2.0``, ``True``)
compare equal to a *different* caller, skipping the permission gate. The
revoke UPDATE has no owner predicate, so this comparison is the only
authorization guarding the write.
"""

from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import PermissionDeniedError
from src.core.servers.handlers.members.invites import MemberInviteMixin

pytestmark = [pytest.mark.servers, pytest.mark.security]

_CODE = "ABCDEFGH"


def _handler(inviter_id, owner_id, *, has_manage=False):
    """Minimal handler exercising the real delete_invite authorization path."""
    revoked = []

    def fetch_one(sql, params):
        if "srv_invites" in sql:
            return {
                "id": 55,
                "server_id": 9,
                "inviter_id": inviter_id,
                "code": _CODE,
            }
        return None

    def execute(sql, params):
        revoked.append((sql, params))

    def require_permission(user_id, server_id, permission):
        if not has_manage:
            raise PermissionDeniedError("Missing " + permission, permission)

    manager = SimpleNamespace(
        get_server=lambda server_id, user_id, member=None: SimpleNamespace(
            owner_id=owner_id
        ),
        require_permission=require_permission,
        _log_audit=lambda *a, **kw: None,
    )
    handler = SimpleNamespace(
        db=SimpleNamespace(fetch_one=fetch_one, execute=execute),
        manager=manager,
    )
    return handler, revoked


@pytest.mark.parametrize("owner_id,caller", [(2.0, 2), (5.0, 5), (True, 1)])
def test_malformed_owner_row_cannot_revoke_foreign_invite(owner_id, caller):
    """A coercible-but-not-genuine owner id must not promote a non-owner."""
    handler, revoked = _handler(inviter_id=7, owner_id=owner_id)
    # Pre-fix: ``2.0 != 2`` / ``True != 1`` is False -> permission gate skipped
    # -> the revoke runs and no exception is raised (fail open).
    with pytest.raises(PermissionDeniedError):
        MemberInviteMixin.delete_invite(handler, caller, _CODE)
    assert revoked == []


@pytest.mark.parametrize("inviter_id,caller", [(2.0, 2), (True, 1)])
def test_malformed_inviter_row_cannot_revoke_foreign_invite(inviter_id, caller):
    """A coercible-but-not-genuine inviter id must not promote a non-creator."""
    handler, revoked = _handler(inviter_id=inviter_id, owner_id=99)
    with pytest.raises(PermissionDeniedError):
        MemberInviteMixin.delete_invite(handler, caller, _CODE)
    assert revoked == []


def test_genuine_inviter_can_still_revoke():
    handler, revoked = _handler(inviter_id=2, owner_id=99)
    MemberInviteMixin.delete_invite(handler, 2, _CODE)
    assert len(revoked) == 1


def test_genuine_owner_can_still_revoke():
    handler, revoked = _handler(inviter_id=7, owner_id=3)
    MemberInviteMixin.delete_invite(handler, 3, _CODE)
    assert len(revoked) == 1


def test_foreign_caller_without_permission_is_still_denied():
    handler, revoked = _handler(inviter_id=7, owner_id=3)
    with pytest.raises(PermissionDeniedError):
        MemberInviteMixin.delete_invite(handler, 2, _CODE)
    assert revoked == []
