"""A rejected passkey registration ceremony must reach the encrypted audit sink.

``PasskeyMixin.verify_passkey_registration`` returned ``None`` as soon as the
WebAuthn verifier rejected the ceremony, without writing an audit row. The
public ``POST /passkeys/register`` route deliberately collapses that refusal
into a uniform 400 ("Registration verification failed") with only a log line,
while every successful registration writes a PASSKEY_REGISTERED row. A forged,
replayed or malformed attestation therefore left no operator-trail record.
The refusal now emits a failed PASSKEY_REGISTERED row with a fixed reason only.

These tests drive the real manager/DB/crypto path (with the WebAuthn verifier
stubbed to reject or accept) and assert exactly one failed row per rejected
ceremony, a fixed sanitized reason with no challenge id / credential id /
email / raw IP, and no failed row for a verified ceremony.

Run with::

    pytest -n 0 -q src/tests/auth/test_passkey_registration_failure_failed_audit.py
"""

import json
import uuid
from unittest.mock import Mock, patch

import pytest

from src.core.auth.models import AuditEventType


IP = "203.0.113.77"


def _register(auth_manager, tag):
    return auth_manager.register(
        username=f"pk_{tag}",
        email=f"pk_{tag}@example.com",
        password="TestPass123!",
    )


def _failed_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log "
            "WHERE event_type = ? AND success = 0 ORDER BY id",
            (AuditEventType.PASSKEY_REGISTERED.value,),
        )
    ]


def _new_rows(db, before):
    return [r for r in _failed_rows(db) if r["id"] not in before]


def _details(mgr, row):
    return json.loads(
        mgr.crypto.decrypt_data(row["details_encrypted"], context=str(row["id"]))
    )


def test_rejected_passkey_registration_emits_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    user = _register(auth_manager, tag)
    mgr = auth_manager._get_manager()
    verifier = Mock()
    verifier.is_available.return_value = True
    verifier.verify_registration.return_value = None

    before = {r["id"] for r in _failed_rows(db)}
    with patch.object(mgr, "passkeys", verifier):
        result = mgr.verify_passkey_registration(
            user_id=user.id,
            challenge_id="probe-challenge-SENTINEL",
            credential_response={"rawId": "probe-credential-SENTINEL"},
            ip_address=IP,
        )

    verifier.verify_registration.assert_called_once()
    assert result is None, "a rejected ceremony must still return None"

    rows = _new_rows(db, before)
    assert len(rows) == 1, (
        "a rejected passkey registration ceremony must emit exactly one "
        f"failed audit row, got {rows!r}"
    )
    row = rows[0]
    assert row["user_id"] == user.id
    assert row["success"] == 0
    assert row["event_type"] == AuditEventType.PASSKEY_REGISTERED.value

    details = _details(mgr, row)
    assert details == {"reason": "passkey_registration_failed"}
    serialised = repr(rows) + repr(details)
    assert "SENTINEL" not in serialised
    assert user.email not in serialised
    assert IP not in serialised


def test_verified_registration_emits_no_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    user = _register(auth_manager, tag)
    mgr = auth_manager._get_manager()
    cred = Mock()
    cred.id = 4242
    cred.credential_id = "credential-id-OK"
    cred.device_name = "test-device"
    cred.device_type = "single_device"
    cred.backed_up = False
    verifier = Mock()
    verifier.is_available.return_value = True
    verifier.verify_registration.return_value = cred

    before = {r["id"] for r in _failed_rows(db)}
    with patch.object(mgr, "passkeys", verifier):
        result = mgr.verify_passkey_registration(
            user_id=user.id,
            challenge_id="probe-ok-challenge",
            credential_response={"rawId": "probe-ok-credential"},
            ip_address=IP,
        )

    verifier.verify_registration.assert_called_once()
    assert result["id"] == 4242
    assert _new_rows(db, before) == [], (
        "a verified ceremony must not be recorded as a refusal"
    )
