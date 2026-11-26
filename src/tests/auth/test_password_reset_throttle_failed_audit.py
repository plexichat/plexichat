"""A throttled password-reset request must reach the encrypted auth audit sink.

``request_password_reset`` caps reset mail at three messages per address per
hour. Once that budget is spent the manager returns silently (to keep the
enumeration-safe response uniform) and emitted no audit row at all: the
stronger abuse signal was invisible in ``auth_audit_log`` while an ordinary
failed login is recorded. Route the refusal through ``_log_audit`` with a
fixed reason only.

These tests drive the real manager/DB/crypto path and assert:

* exactly one failed ``PASSWORD_RESET_REQUEST`` row per throttled refusal,
* the row is attributed to the requesting account and its details carry only
  a fixed reason -- no submitted email address,
* a normal (unthrottled) request is not mislabelled as a refusal, and
* the public boolean result stays uniform (no account enumeration).

Run with::

    pytest src/tests/auth/test_password_reset_throttle_failed_audit.py -q -n 0
"""

import json
import uuid
from unittest.mock import patch

from src.core.auth.models import AuditEventType
from src.utils import encryption


def _registered_user(db, auth_manager, email):
    """Create an account without sending verification mail during registration."""
    mgr = auth_manager._get_manager()
    mgr.email_sender = None
    unique = uuid.uuid4().hex[:12]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = mgr.register(f"reset_audit_{unique}", email, "TestPass123!")
    return mgr, user


def _reset_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE event_type = ? ORDER BY id",
            (AuditEventType.PASSWORD_RESET_REQUEST.value,),
        )
    ]


def test_throttled_reset_request_emits_failed_audit_row(
    db, auth_manager, email_sender
):
    email = f"reset_audit_{uuid.uuid4().hex[:10]}@test.local"
    mgr, user = _registered_user(db, auth_manager, email)
    mgr.email_sender = email_sender

    # Spend the three-email-per-hour budget.
    for _ in range(3):
        assert mgr.request_password_reset(email) is True
    assert email_sender.send.call_count == 3

    before = {r["id"] for r in _reset_rows(db)}
    # Fourth call takes the throttle branch; the public result stays uniform.
    assert mgr.request_password_reset(email) is True

    new_rows = [r for r in _reset_rows(db) if r["id"] not in before]
    # Non-vacuity: the fourth call really took the throttle branch -- it did
    # not mint another token or send another mail.
    assert email_sender.send.call_count == 3
    assert len(new_rows) == 1, (
        "a throttled reset request must emit exactly one failed audit row, "
        f"got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["success"] == 0
    assert row["user_id"] == user.id
    assert row["event_type"] == AuditEventType.PASSWORD_RESET_REQUEST.value

    details = json.loads(
        mgr.crypto.decrypt_data(
            row["details_encrypted"], context=str(row["id"])
        )
    )
    assert details == {"reason": "per_email_reset_throttle"}
    serialised = repr(new_rows) + repr(details)
    assert email not in serialised


def test_unthrottled_reset_request_emits_no_failed_audit_row(
    db, auth_manager, email_sender
):
    """A normal first request is not a refusal; no failed row is emitted."""
    email = f"reset_audit_ok_{uuid.uuid4().hex[:10]}@test.local"
    mgr, user = _registered_user(db, auth_manager, email)
    mgr.email_sender = email_sender

    before = {r["id"] for r in _reset_rows(db)}
    assert mgr.request_password_reset(email) is True
    new_rows = [r for r in _reset_rows(db) if r["id"] not in before]
    assert email_sender.send.call_count == 1
    assert new_rows == [], (
        "a normal reset request must not be recorded as a failed refusal"
    )
