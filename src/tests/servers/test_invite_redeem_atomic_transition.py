"""Invite redemption is ONE transaction: consume + membership grant.

``use_invite`` spends the invite's single use with a guarded autocommitted
``UPDATE srv_invites SET uses = uses + 1`` and then writes ``srv_members`` in a
separate autocommit. A failure (or crash) between the two left the bearer
credential spent with no membership; a membership row that landed before the
failure survived the compensating uses-decrement, so a max-uses invite could
be redeemed again. These tests inject a failure after a partial membership
write and assert the whole redemption rolled back.
"""

from __future__ import annotations

import hashlib
import uuid
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.unit


class _InjectedFailure(RuntimeError):
    pass


def _digest(code):
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _invite(db, manager, server_id, channel_id, inviter_id, max_uses=1):
    code = "ZA7INV" + uuid.uuid4().hex[:12]
    now = manager._get_timestamp()
    db.execute(
        "INSERT INTO srv_invites "
        "(id, code, server_id, channel_id, inviter_id, max_age, max_uses, uses, "
        "temporary, created_at, expires_at, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, NULL, 0)",
        (
            manager._generate_id(),
            _digest(code),
            server_id,
            channel_id,
            inviter_id,
            0,
            max_uses,
            now,
        ),
    )
    return code


def _setup(db, server_manager, three_users):
    owner, joiner, _ = three_users
    server = server_manager.create_server(owner.id, f"ZA7-{uuid.uuid4().hex[:8]}")
    channels = server_manager.get_channels(owner.id, server.id)
    return server, owner, joiner, channels[0].id


def _uses(db, code):
    row = db.fetch_one("SELECT uses FROM srv_invites WHERE code = ?", (_digest(code),))
    return row["uses"]


def _member_count(db, server_id, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server_id, user_id),
    )
    return row["c"]


def test_membership_failure_rolls_back_invite_consume(db, server_manager, three_users):
    server, owner, joiner, channel_id = _setup(db, server_manager, three_users)
    code = _invite(db, server_manager, server.id, channel_id, owner.id)

    def partial_then_fail(server_id, user_id, inviter_id=None, temporary=False):
        # A membership row that lands before the failure must NOT survive a
        # failed redemption, and neither may the already-spent invite use.
        now = server_manager._get_timestamp()
        db.execute(
            "INSERT INTO srv_members "
            "(id, server_id, user_id, joined_at, updated_at, inviter_id, is_temporary) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                server_manager._generate_id(),
                server_id,
                user_id,
                now,
                now,
                inviter_id,
                0,
            ),
        )
        raise _InjectedFailure("mid-transition failure")

    with patch.object(server_manager.member_handler, "add_member", partial_then_fail):
        with pytest.raises(_InjectedFailure):
            server_manager.use_invite(joiner.id, code)

    assert _member_count(db, server.id, joiner.id) == 0, "partial membership survived"
    assert _uses(db, code) == 0, "invite use was spent by a failed redemption"


def test_successful_redeem_commits_both_writes(db, server_manager, three_users):
    server, owner, joiner, channel_id = _setup(db, server_manager, three_users)
    code = _invite(db, server_manager, server.id, channel_id, owner.id)

    member = server_manager.use_invite(joiner.id, code)

    assert member is not None
    assert _member_count(db, server.id, joiner.id) == 1
    assert _uses(db, code) == 1
