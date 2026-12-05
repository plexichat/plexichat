"""SEC-18: an invite from a locked/frozen creator must not be redeemable.

An invite code is a bearer credential minted under the creator's live
authority. The row-level revoked/expiry/uses guards and the request-time
issuer-permission recheck do not observe ``auth_users.account_locked`` or
``deletion_status = 'frozen'``, so a locked/frozen creator's code stayed
cashable. These tests pin that redemption refuses such a code, revokes the
row (uniform 404 semantics), and still honours an active creator's code.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest

from src.core.servers.exceptions import InviteNotFoundError
from src.core.servers.handlers.members.invites import MemberInviteMixin

pytestmark = pytest.mark.unit


class _Mgr:
    def _get_timestamp(self) -> int:
        return 1000

    def _log_audit(self, *args: Any, **kwargs: Any) -> None:
        pass


class _Cursor:
    rowcount = 1


class _DB:
    def __init__(self, row: dict, state: dict | None):
        self.row = dict(row)
        self.state = state
        self.in_transaction = False

    def begin_transaction(self) -> None:
        self.in_transaction = True

    def commit(self) -> None:
        self.in_transaction = False

    def rollback(self) -> None:
        self.in_transaction = False

    def fetch_one(self, sql: str, params: tuple) -> dict | None:
        if "auth_users" in sql:
            return None if self.state is None else dict(self.state)
        if "srv_invites" in sql and params and params[0] == self.row["code"]:
            return dict(self.row)
        return None

    def execute(self, sql: str, params: tuple) -> _Cursor:
        if "revoked = 1" in sql:
            self.row["revoked"] = 1
        elif "uses = uses + 1" in sql:
            self.row["uses"] += 1
        return _Cursor()


class _Mixin(MemberInviteMixin):
    def __init__(self, db: _DB):
        self.db = db
        self.manager = _Mgr()
        self.joined: list[tuple] = []

    def add_member(self, server_id, user_id, inviter_id=None, temporary=False):
        self.joined.append((server_id, user_id, inviter_id, temporary))
        return ("member", server_id, user_id)


def _row() -> dict:
    return dict(
        id=1,
        # The table stores a one-way digest; use_invite hashes the presented
        # code before every lookup, so the fake row must carry the digest.
        code=hashlib.sha256(b"SEC18CODE").hexdigest(),
        server_id=500,
        channel_id=700,
        inviter_id=900,
        max_age=100,
        max_uses=0,
        uses=0,
        temporary=0,
        created_at=900,
        expires_at=None,
        revoked=0,
    )


@pytest.mark.parametrize(
    "state",
    [
        {"account_locked": 1, "deletion_status": "active"},
        {"account_locked": 0, "deletion_status": "frozen"},
    ],
    ids=["locked", "frozen"],
)
def test_locked_or_frozen_creator_invite_is_refused(state: dict) -> None:
    db = _DB(_row(), state)
    mixin = _Mixin(db)
    with pytest.raises(InviteNotFoundError):
        mixin.use_invite(user_id=42, code="SEC18CODE")
    assert db.row["revoked"] == 1, "refused code must be revoked for uniform 404"
    assert db.row["uses"] == 0
    assert mixin.joined == [], "no membership/role may be granted"


def test_active_creator_invite_still_redeems() -> None:
    db = _DB(_row(), {"account_locked": 0, "deletion_status": "active"})
    mixin = _Mixin(db)
    mixin.use_invite(user_id=42, code="SEC18CODE")
    assert mixin.joined == [(500, 42, 900, False)]
    assert db.row["revoked"] == 0
