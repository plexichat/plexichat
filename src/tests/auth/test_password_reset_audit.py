"""A completed password reset must reach the encrypted auth audit sink.

``reset_password`` rotates the password hash and retires every session,
trusted device, OAuth grant/code, admin session and pending 2FA challenge, but
it wrote no ``auth_audit_log`` row at all: the account-recovery path was
invisible to the operator audit trail while even a throttled reset *request*
is recorded. The ``PASSWORD_RESET`` event type existed but was never emitted.

These tests drive the real manager/DB/crypto path and assert:

* one successful ``PASSWORD_RESET`` row per completed reset, attributed to the
  recovered account;
* a rejected token writes no row;
* the audit row carries neither the new password nor the reset token.

Run with::

    pytest src/tests/auth/test_password_reset_audit.py -q -n 0
"""

import re
import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.models import AuditEventType
from src.utils import encryption

_TOKEN_RE = re.compile(r"Token \(fallback\):\s*(\S+)")


def _registered_user(auth_manager):
    """Create an account without sending verification mail at registration."""
    mgr = auth_manager._get_manager()
    mgr.email_sender = None
    unique = uuid.uuid4().hex[:12]
    username = f"reset_audit_{unique}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = mgr.register(username, f"{username}@test.local", "TestPass123!")
    return mgr, user


def _reset_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE event_type = ? ORDER BY id",
            (AuditEventType.PASSWORD_RESET.value,),
        )
    ]


def test_completed_reset_emits_success_audit_row(db, auth_manager, email_sender):
    mgr, user = _registered_user(auth_manager)
    mgr.email_sender = email_sender
    email = f"{user.username}@test.local"

    assert mgr.request_password_reset(email) is True
    body = email_sender.send.call_args.args[2]
    match = _TOKEN_RE.search(body)
    assert match, "reset mail did not carry a fallback token"
    token = match.group(1)

    before = {r["id"] for r in _reset_rows(db)}
    assert mgr.reset_password(token, "BrandNewPassword789!") is True

    new_rows = [r for r in _reset_rows(db) if r["id"] not in before]
    assert len(new_rows) == 1, (
        f"a completed password reset must emit exactly one audit row, got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["success"] == 1
    assert row["user_id"] == user.id
    assert row["event_type"] == AuditEventType.PASSWORD_RESET.value

    # The sink stores no free-form payload for this event, and nothing in the
    # row may carry the fresh password or the redeemed reset token.
    serialised = repr(new_rows)
    assert "BrandNewPassword789!" not in serialised
    assert token not in serialised


def test_rejected_reset_token_emits_no_audit_row(db, auth_manager):
    mgr, _user = _registered_user(auth_manager)
    before = len(_reset_rows(db))

    with pytest.raises(TokenInvalidError):
        mgr.reset_password("invalid_token", "BrandNewPassword789!")

    assert len(_reset_rows(db)) == before, (
        "a rejected reset token must not be recorded as a completed reset"
    )
