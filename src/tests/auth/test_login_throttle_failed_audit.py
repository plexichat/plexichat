"""Throttled user logins must reach the encrypted auth audit sink.

``LoginMixin.login`` refused a source that exhausted either the global
credential-stuffing budget or the per-(user, IP) failure budget with a bare
``InvalidCredentialsError`` and no audit row at all. A wrong password on the
same path emits ``LOGIN_FAILED``; the throttle rejection -- the stronger
credential-stuffing signal -- was invisible in ``auth_audit_log``.

These tests drive the real manager/DB/crypto path. They assert:

* exactly one failed ``LOGIN_FAILED`` row is emitted per throttled refusal,
* the public error stays uniform (no account enumeration), and
* the encrypted details carry only a fixed reason -- no submitted username,
  password or raw source IP spelling.

Run with::

    pytest src/tests/auth/test_login_throttle_failed_audit.py -q -n 0
"""

import json
import uuid

import pytest

from src.core.auth.exceptions import InvalidCredentialsError
from src.core.auth.models import AuditEventType


def _rows(db, user_id=None):
    if user_id is None:
        return [
            dict(r)
            for r in db.fetch_all(
                "SELECT * FROM auth_audit_log ORDER BY id"
            )
        ]
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE user_id = ? ORDER BY id", (user_id,)
        )
    ]


def _audit_ids(rows):
    return {r["id"] for r in rows}


def _throttle_row(new_rows):
    failed = [
        r
        for r in new_rows
        if r["event_type"] == AuditEventType.LOGIN_FAILED.value
        and r["success"] == 0
        and r["details_encrypted"]
    ]
    assert len(failed) == 1, (
        "a throttled login must emit exactly one failed audit row, "
        f"got {new_rows!r}"
    )
    return failed[0]


def test_global_ip_throttle_emits_failed_audit_row(db, auth_manager, monkeypatch):
    mgr = auth_manager._get_manager()
    monkeypatch.setitem(mgr._config["security"], "credential_stuffing_ip_limit", 2)
    ip = "198.51.100.77"
    mgr._ensure_failed_logins_table()
    ip_index = mgr._failure_ip_index(ip)
    db.execute(
        "INSERT INTO auth_failed_logins "
        "(user_id, ip_index, attempts, last_attempt_at) VALUES (-1, ?, ?, ?)",
        (ip_index, 5, mgr._get_timestamp()),
    )
    assert mgr._global_ip_throttle_active(ip_index), "precondition: throttle active"

    before = _audit_ids(_rows(db))
    unknown_user = "no_such_user_" + uuid.uuid4().hex[:8]
    with pytest.raises(InvalidCredentialsError) as caught:
        mgr.login(unknown_user, "WrongPassword!", ip_address=ip)
    assert "Invalid credentials" in str(caught.value)

    new_rows = [r for r in _rows(db) if r["id"] not in before]
    row = _throttle_row(new_rows)
    # The global budget is checked before the account lookup, so no user may
    # be attributed (that would be an enumeration oracle).
    assert row["user_id"] is None

    details = json.loads(
        mgr.crypto.decrypt_data(
            row["details_encrypted"], context=str(row["id"])
        )
    )
    assert details == {"reason": "source_ip_credential_stuffing_throttle"}
    serialised = repr(new_rows) + repr(details)
    assert unknown_user not in serialised
    assert "WrongPassword!" not in serialised
    assert ip not in serialised


def test_per_user_ip_throttle_emits_failed_audit_row(
    db, auth_manager, test_user, monkeypatch
):
    mgr = auth_manager._get_manager()
    # Keep the cross-account budget out of the way so the per-(user, IP) gate is
    # the one that rejects this attempt.
    monkeypatch.setitem(mgr._config["security"], "credential_stuffing_ip_limit", 100000)
    monkeypatch.setitem(mgr._config["security"], "max_failed_attempts", 5)
    ip = "198.51.100.88"
    mgr._ensure_failed_logins_table()
    ip_index = mgr._failure_ip_index(ip)
    db.execute(
        "INSERT INTO auth_failed_logins "
        "(user_id, ip_index, attempts, last_attempt_at) VALUES (?, ?, ?, ?)",
        (test_user.id, ip_index, 10, mgr._get_timestamp()),
    )
    assert mgr._ip_throttle_active(test_user.id, ip_index), "precondition"

    before = _audit_ids(_rows(db))
    with pytest.raises(InvalidCredentialsError) as caught:
        mgr.login(test_user.username, "WrongPassword!", ip_address=ip)
    assert "Invalid credentials" in str(caught.value)

    new_rows = [r for r in _rows(db) if r["id"] not in before]
    row = _throttle_row(new_rows)
    assert row["user_id"] == test_user.id

    details = json.loads(
        mgr.crypto.decrypt_data(
            row["details_encrypted"], context=str(row["id"])
        )
    )
    assert details == {"reason": "per_user_ip_throttle"}
    serialised = repr(new_rows) + repr(details)
    assert test_user.username not in serialised
    assert "WrongPassword!" not in serialised
    assert ip not in serialised
