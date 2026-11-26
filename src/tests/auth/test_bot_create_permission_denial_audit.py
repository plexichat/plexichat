"""A denied bot creation must reach the encrypted audit sink.

``BotMixin.create_bot`` emitted ``BOT_CREATED`` only on the success path. A
caller lacking the base ``bots.create`` right was refused with
``PermissionDeniedError`` but produced no audit row at all, so an attempt to
mint a bot credential without authorization was invisible in
``auth_audit_log``. The ``success`` column exists precisely to record refused
privileged actions (cf. ``LOGIN_FAILED``).

Run with::

    pytest src/tests/auth/test_bot_create_permission_denial_audit.py -q -n 0
"""

import uuid

import pytest

from src.core.auth.exceptions import PermissionDeniedError
from src.core.auth.permissions import permissions_to_json


def _bot_name(tag):
    return f"createaudit_{tag}_{uuid.uuid4().hex[:8]}"


def _audit_rows(db, user_id):
    return [
        dict(row)
        for row in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE user_id = ?", (user_id,)
        )
    ]


def _revoke_bot_creation(db, user_id):
    db.execute(
        "UPDATE auth_users SET permissions = ? WHERE id = ?",
        (permissions_to_json({"bots.manage": True}), user_id),
    )


def test_denied_bot_creation_emits_failed_audit_row(db, auth_manager, test_user):
    _revoke_bot_creation(db, test_user.id)
    username = _bot_name("deny")
    before = {row["id"] for row in _audit_rows(db, test_user.id)}

    with pytest.raises(PermissionDeniedError):
        auth_manager.create_bot(test_user.id, username, "Denied Bot")

    new_rows = [
        row for row in _audit_rows(db, test_user.id) if row["id"] not in before
    ]
    denied = [
        row
        for row in new_rows
        if row["event_type"] == "bot_created" and row["success"] == 0
    ]
    assert len(denied) == 1, (
        "a refused bot creation must emit exactly one failed audit row, "
        f"got {new_rows!r}"
    )

    # Audit metadata stays sanitized: no requested bot name, no permission
    # map and no token may reach the sink.
    serialised = repr(new_rows)
    assert username not in serialised
    assert "bots.create" not in serialised
    assert "bots.manage" not in serialised

    # The denial must fail closed: no bot account was minted.
    assert (
        db.fetch_one("SELECT 1 FROM auth_bots WHERE username = ?", (username,))
        is None
    )


def test_authorized_bot_creation_still_emits_success_audit(db, auth_manager, test_user):
    """Control: the legitimate create path keeps its success=True audit row."""
    before = {row["id"] for row in _audit_rows(db, test_user.id)}
    bot = auth_manager.create_bot(test_user.id, _bot_name("ok"), "Control Bot")
    new_rows = [
        row for row in _audit_rows(db, test_user.id) if row["id"] not in before
    ]
    assert any(
        row["event_type"] == "bot_created" and row["success"] == 1
        for row in new_rows
    ), "the success path must keep emitting a successful audit row"
    assert bot.token
