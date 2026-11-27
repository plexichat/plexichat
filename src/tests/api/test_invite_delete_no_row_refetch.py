"""Invite deletion must read the srv_invites row only once per request.

DELETE /channels/invites/{code} resolves the invite first so it can emit
INVITE_DELETE with the real guild id. ``MemberInviteMixin.delete_invite``
used to re-run the identical
``SELECT * FROM srv_invites WHERE code = ? AND revoked = 0`` solely to
authorize the revoke, so every delete paid two point reads of the same row.
The already-resolved invite is now handed to a row-accepting helper.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.channels.invites import ChannelInvitesMixin
from src.core.auth.models import AccountType, TokenInfo
from src.core.servers.handlers.members.invites import MemberInviteMixin

pytestmark = [pytest.mark.unit]

_CODE = "ABC12345"
_OWNER = 111
_SERVER = 9
_INVITE_ID = 55


def _user(user_id: int = _OWNER) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


class _SpyDB:
    """Counts point reads of the srv_invites row under test."""

    def __init__(self):
        self.invite_reads = []

    def fetch_one(self, sql, params=()):
        if "FROM srv_invites" in sql:
            self.invite_reads.append(tuple(params))
            return {
                "id": _INVITE_ID,
                "server_id": _SERVER,
                "inviter_id": _OWNER,
                "code": _CODE,
            }
        return None

    def execute(self, sql, params=()):
        return SimpleNamespace(rowcount=1, close=lambda: None)


def _facade(db):
    """Servers facade wired to the real delete_invite handler over a spy DB."""
    manager = SimpleNamespace(
        get_server=lambda server_id, user_id: SimpleNamespace(owner_id=_OWNER),
        require_permission=lambda *a, **k: None,
        _log_audit=lambda *a, **k: None,
    )
    handler = SimpleNamespace(db=db, manager=manager)

    class Facade:
        def get_invite(self, code):
            row = db.fetch_one(
                "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0", (code,)
            )
            if not row:
                return None
            invite = SimpleNamespace(**row)
            invite.code = code
            return invite

        def delete_invite(self, user_id, code, invite=None):
            import inspect

            fn = MemberInviteMixin.delete_invite
            # Signature guard keeps this assertion meaningful against the
            # pre-fix code, which accepted only (user_id, code) and re-read.
            if "invite" in inspect.signature(fn).parameters:
                return fn(handler, user_id, code, invite=invite)
            return fn(handler, user_id, code)

    return Facade()


@pytest.mark.asyncio
async def test_delete_invite_reads_srv_invites_once():
    db = _SpyDB()
    mixin = ChannelInvitesMixin()
    with (
        patch.object(api, "get_servers", return_value=_facade(db)),
        patch("src.core.events.gateway_emit.emit_invite_delete", return_value=None),
    ):
        result = await mixin._delete_invite(_CODE, _user())

    assert result == {"success": True}
    # Pre-fix: get_invite + delete_invite each issued the same point read.
    assert len(db.invite_reads) == 1, (
        "invite delete re-read the srv_invites row: "
        f"{len(db.invite_reads)} point reads"
    )
    assert db.invite_reads[0][0] == _CODE


def test_row_accepting_delete_issues_no_extra_fetch_and_still_authorizes():
    db = _SpyDB()
    handler = SimpleNamespace(
        db=db,
        manager=SimpleNamespace(
            get_server=lambda *a: SimpleNamespace(owner_id=_OWNER),
            require_permission=lambda *a, **k: None,
            _log_audit=lambda *a, **k: None,
        ),
    )
    row = db.fetch_one("SELECT * FROM srv_invites WHERE code = ?", (_CODE,))
    assert len(db.invite_reads) == 1
    assert MemberInviteMixin.delete_invite(handler, _OWNER, _CODE, invite=row) is True
    assert len(db.invite_reads) == 1  # no refetch of the supplied row


def test_direct_delete_without_row_still_reads_once():
    db = _SpyDB()
    handler = SimpleNamespace(
        db=db,
        manager=SimpleNamespace(
            get_server=lambda *a: SimpleNamespace(owner_id=_OWNER),
            require_permission=lambda *a, **k: None,
            _log_audit=lambda *a, **k: None,
        ),
    )
    assert MemberInviteMixin.delete_invite(handler, _OWNER, _CODE) is True
    assert len(db.invite_reads) == 1
