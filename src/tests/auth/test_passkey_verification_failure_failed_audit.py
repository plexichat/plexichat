"""A rejected passkey assertion must reach the encrypted audit sink.

``PasskeyMixin.verify_passkey_authentication`` raised ``InvalidCredentialsError``
as soon as ``verify_authentication`` returned falsy, without writing an audit
row. The public route deliberately collapses every refusal into one uniform
401 and only emits a log line, so a stolen-key / credential-stuffing attempt
left no operator-trail record -- unlike every other passkey outcome. Route the
refusal through ``_log_audit`` with a fixed reason only.

These tests drive the real manager/DB/crypto path (with the WebAuthn verifier
stubbed to reject or accept the assertion) and assert:

* exactly one failed ``PASSKEY_AUTHENTICATED`` row per rejected assertion,
* the row is unattributed and its details carry only a fixed reason -- no
  submitted challenge id, credential id or raw IP,
* a verified assertion is not mislabelled as a refusal, and
* the public manager exception type is unchanged.

Run with::

    pytest src/tests/auth/test_passkey_verification_failure_failed_audit.py -q -n 0
"""

import json
from unittest.mock import Mock, patch

import pytest

from src.core.auth.exceptions import InvalidCredentialsError, UserNotFoundError
from src.core.auth.models import AuditEventType


def _failed_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE event_type = ? ORDER BY id",
            (AuditEventType.PASSKEY_AUTHENTICATED.value,),
        )
    ]


def test_rejected_passkey_assertion_emits_failed_audit_row(db, auth_manager):
    mgr = auth_manager._get_manager()
    verifier = Mock()
    verifier.is_available.return_value = True
    verifier.verify_authentication.return_value = None

    before = {r["id"] for r in _failed_rows(db)}
    with patch.object(mgr, "passkeys", verifier):
        with pytest.raises(InvalidCredentialsError):
            mgr.verify_passkey_authentication(
                challenge_id="probe-challenge-SENTINEL",
                credential_response={"rawId": "probe-credential-SENTINEL"},
                ip_address="203.0.113.77",
                user_agent="ProbeUA/1.0",
            )

    # Non-vacuity: the verifier really ran and rejected the assertion.
    verifier.verify_authentication.assert_called_once()

    new_rows = [r for r in _failed_rows(db) if r["id"] not in before]
    assert len(new_rows) == 1, (
        "a rejected passkey assertion must emit exactly one failed audit row, "
        f"got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["success"] == 0
    assert row["user_id"] is None
    assert row["event_type"] == AuditEventType.PASSKEY_AUTHENTICATED.value

    details = json.loads(
        mgr.crypto.decrypt_data(row["details_encrypted"], context=str(row["id"]))
    )
    assert details == {"reason": "passkey_verification_failed"}
    serialised = repr(new_rows) + repr(details)
    assert "SENTINEL" not in serialised
    assert "203.0.113.77" not in serialised


def test_verified_assertion_emits_no_failed_audit_row(db, auth_manager):
    """A verified assertion is not a refusal; no failed row is emitted."""
    mgr = auth_manager._get_manager()
    verifier = Mock()
    verifier.is_available.return_value = True
    # A truthy result reaches the success path; the unknown user id then raises
    # before any audit write, which is enough to prove no failed row is added.
    verifier.verify_authentication.return_value = {
        "user_id": 999999999,
        "credential_id": "probe-credential",
    }

    before = {r["id"] for r in _failed_rows(db)}
    with patch.object(mgr, "passkeys", verifier):
        with pytest.raises(UserNotFoundError):
            mgr.verify_passkey_authentication(
                challenge_id="probe-ok-challenge",
                credential_response={"rawId": "probe-ok-credential"},
                ip_address="203.0.113.78",
                user_agent="ProbeUA/1.0",
            )

    verifier.verify_authentication.assert_called_once()
    new_rows = [r for r in _failed_rows(db) if r["id"] not in before]
    assert new_rows == [], (
        "a verified assertion must not be recorded as a failed refusal"
    )
