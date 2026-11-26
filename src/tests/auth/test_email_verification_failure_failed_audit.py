"""A rejected email-verification token must reach the encrypted audit sink.

``RegistrationMixin.verify_email`` returned ``False`` on every refusal
(malformed token, unknown/expired/used token, mismatched secret, replayed
consume, address-guard miss) with no audit row, while the success path and
every other auth outcome are recorded. The public route collapses every
refusal into one uniform 400 and only logs it, so a brute-forced or replayed
verification token left no operator-trail record. Each refusal is now routed
through ``_log_audit`` with a fixed reason only.

Run with::

    pytest src/tests/auth/test_email_verification_failure_failed_audit.py -q -n 0
"""

import json
import uuid
from unittest.mock import patch

from src.core.auth.models import AuditEventType
from src.core.auth.tokens import parse_token
from src.utils import encryption


def _register(auth_manager, label="vfail"):
    unique = uuid.uuid4().hex[:10]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    mgr = auth_manager._get_manager()
    mgr.email_sender = None
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    return user, email


def _fresh_token(auth_manager, email_sender, user, email):
    mgr = auth_manager._get_manager()
    mgr.email_sender = email_sender
    email_sender.send.reset_mock()
    assert mgr._send_verification_email(user.id, email)
    body = email_sender.send.call_args[0][2]
    return body.split("Verification Token: ")[1].strip()


def _failed_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log "
            "WHERE event_type = ? AND success = 0 ORDER BY id",
            (AuditEventType.EMAIL_VERIFIED.value,),
        )
    ]


def _details(mgr, row):
    return json.loads(
        mgr.crypto.decrypt_data(row["details_encrypted"], context=str(row["id"]))
    )


def test_replayed_token_emits_failed_audit_row(db, auth_manager, email_sender):
    user, email = _register(auth_manager)
    token = _fresh_token(auth_manager, email_sender, user, email)

    # First verify consumes the token on the success path.
    assert auth_manager.verify_email(token) is True

    before = {r["id"] for r in _failed_rows(db)}
    # Replay: the used-token refusal has a resolved user id.
    assert auth_manager.verify_email(token) is False

    new_rows = [r for r in _failed_rows(db) if r["id"] not in before]
    assert len(new_rows) == 1, (
        "a replayed verification token must emit exactly one failed audit row, "
        f"got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["event_type"] == AuditEventType.EMAIL_VERIFIED.value
    assert row["success"] == 0
    assert row["user_id"] == user.id
    details = _details(auth_manager._get_manager(), row)
    assert details == {"reason": "email_verification_failed"}
    serialised = repr(new_rows) + repr(details)
    assert token not in serialised


def test_bad_secret_token_emits_failed_audit_row(db, auth_manager, email_sender):
    user, email = _register(auth_manager, "vfailsecret")
    token = _fresh_token(auth_manager, email_sender, user, email)
    tid = parse_token(token)["id"]
    # Well-formed token id, wrong secret -- the credential-guessing path.
    tampered = f"email.{tid}.{'A' * 43}"

    before = {r["id"] for r in _failed_rows(db)}
    assert auth_manager.verify_email(tampered) is False

    new_rows = [r for r in _failed_rows(db) if r["id"] not in before]
    assert len(new_rows) == 1, (
        "a mismatched-secret refusal must emit exactly one failed audit row, "
        f"got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["success"] == 0
    assert row["user_id"] == user.id
    details = _details(auth_manager._get_manager(), row)
    assert details == {"reason": "email_verification_failed"}
    serialised = repr(new_rows) + repr(details)
    assert tampered not in serialised


def test_malformed_token_emits_unattributed_failed_audit_row(db, auth_manager):
    before = {r["id"] for r in _failed_rows(db)}
    assert auth_manager.verify_email("not-a-token") is False

    new_rows = [r for r in _failed_rows(db) if r["id"] not in before]
    assert len(new_rows) == 1, (
        "a malformed token must emit exactly one unattributed failed audit row, "
        f"got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["success"] == 0
    assert row["user_id"] is None
    details = _details(auth_manager._get_manager(), row)
    assert details == {"reason": "email_verification_failed"}


def test_successful_verification_emits_no_failed_audit_row(
    db, auth_manager, email_sender
):
    user, email = _register(auth_manager, "vfailok")
    token = _fresh_token(auth_manager, email_sender, user, email)

    before = {r["id"] for r in _failed_rows(db)}
    assert auth_manager.verify_email(token) is True
    new_rows = [r for r in _failed_rows(db) if r["id"] not in before]
    assert new_rows == [], (
        "a successful verification must not be recorded as a refusal"
    )
