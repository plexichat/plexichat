"""Admin OTP login backup-code burn must not mint a session on a rotated secret.

``OTPMixin.verify_otp`` verified a presented backup code against the
snapshot read from ``admin_users``, but its single-use burn writes
(hashed and legacy-plaintext branches) re-asserted only the backup blob --
neither secret column. The TOTP claim in the same function already
re-asserts both secret columns. On a legacy row whose active secret sits
in the plaintext ``totp_secret`` column (encrypted empty), a sibling
rotating only ``totp_secret`` between the snapshot read and the burn left
the backup predicate satisfied: the stale caller burned a backup code of
the rotated credential and was minted an admin session over the new
second factor. Mirrors the sibling fixes in the ``verify_otp`` TOTP
claim, ``disable_otp`` (including its backup-code burn),
``verify_otp_setup``, ``begin_otp_setup``, the login-path install and
``regenerate_backup_codes``: re-assert both secret columns of the
verified snapshot in the burn; the backup-blob predicate stays last so
existing fake-DB doubles keyed on the final parameter keep working.

The concurrent rotation is injected deterministically inside the
stubbed snapshot read (the snapshot is returned, then the sibling
change lands before the UPDATE) against a real sqlite row -- no sleeps
or wall-clock timing.
"""

import hashlib
import json
import sqlite3
from unittest.mock import MagicMock

import pyotp
import pytest

from src.core.admin.auth import otp_mixin as om

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_045
_BACKUP_CODE = "DEADBEEF"
_OTHER_BACKUP_CODE = "ABCDEF01"


def _digest(code):
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


def _connection(old_secret, backup_codes_hash=None, backup_codes=None):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE admin_users ("
        "id INTEGER PRIMARY KEY, totp_secret TEXT, "
        "totp_secret_encrypted TEXT, totp_enabled INTEGER, "
        "must_setup_otp INTEGER, backup_codes TEXT, backup_codes_hash TEXT, "
        "otp_last_used_code TEXT, otp_last_used_at INTEGER, last_login INTEGER)"
    )
    conn.execute(
        "CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER)"
    )
    # Legacy enabled row: plaintext secret only, encrypted empty.
    conn.execute(
        "INSERT INTO admin_users VALUES "
        f"({_ADMIN_ID}, ?, NULL, 1, 0, ?, ?, NULL, NULL, NULL)",
        (old_secret, backup_codes, backup_codes_hash),
    )
    conn.commit()
    return conn


class _RealDB:
    """Real sqlite handle; optionally rotates the plaintext secret mid-call."""

    def __init__(self, conn, rotate_to=None):
        self.conn = conn
        self.rotate_to = rotate_to

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, tuple(params)).fetchone()
        snapshot = dict(row) if row is not None else None
        if snapshot is not None and self.rotate_to is not None:
            # Sibling-worker change lands AFTER this call's snapshot read
            # and BEFORE its UPDATE; the stale snapshot is still handed
            # back, exactly like a real raced SELECT would.
            self.conn.execute(
                "UPDATE admin_users SET totp_secret = ? WHERE id = ?",
                (self.rotate_to, _ADMIN_ID),
            )
            self.conn.commit()
        return snapshot

    def execute(self, sql, params=()):
        return self.conn.execute(sql, tuple(params))


def _mixin(monkeypatch, db):
    monkeypatch.setattr(om, "_validate_otp_challenge", lambda *a, **k: True)
    monkeypatch.setattr(om, "_consume_otp_challenge", lambda *a, **k: None)
    monkeypatch.setattr(om, "_check_admin_otp_budget", lambda *a, **k: True)
    monkeypatch.setattr(om, "_check_otp_attempt_limit", lambda *a, **k: True)
    obj = object.__new__(om.OTPMixin)
    obj._db = db
    obj.create_session = MagicMock(return_value="session-token")
    obj.check_password_change_required = MagicMock(return_value=False)
    return obj


def _row(conn):
    return dict(
        conn.execute(
            "SELECT totp_secret, totp_secret_encrypted, totp_enabled, "
            "backup_codes, backup_codes_hash, last_login "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _verify_backup(monkeypatch, conn, rotate_to=None):
    mixin = _mixin(monkeypatch, _RealDB(conn, rotate_to=rotate_to))
    result = mixin.verify_otp(_ADMIN_ID, _BACKUP_CODE, "challenge")
    return mixin, result


def test_verify_hashed_backup_burn_denies_when_plaintext_rotates(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    blob = json.dumps([_digest(_BACKUP_CODE), _digest(_OTHER_BACKUP_CODE)])
    conn = _connection(old_secret, backup_codes_hash=blob)

    mixin, result = _verify_backup(monkeypatch, conn, rotate_to=other_secret)

    assert result.success is False
    assert result.token is None
    mixin.create_session.assert_not_called()
    row = _row(conn)
    # The rotated secret survives untouched: no backup code was burned
    # and no session was minted over the new second factor.
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["backup_codes_hash"] == blob
    assert row["last_login"] is None


def test_verify_plaintext_backup_burn_denies_when_plaintext_rotates(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    plaintext = f"AAAAAAAA,{_BACKUP_CODE},{_OTHER_BACKUP_CODE}"
    conn = _connection(old_secret, backup_codes=plaintext)

    mixin, result = _verify_backup(monkeypatch, conn, rotate_to=other_secret)

    assert result.success is False
    assert result.token is None
    mixin.create_session.assert_not_called()
    row = _row(conn)
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["backup_codes"] == plaintext
    assert row["last_login"] is None


def test_verify_via_hashed_backup_succeeds_when_snapshot_current(monkeypatch):
    old_secret = pyotp.random_base32()
    blob = json.dumps([_digest(_BACKUP_CODE), _digest(_OTHER_BACKUP_CODE)])
    conn = _connection(old_secret, backup_codes_hash=blob)

    mixin, result = _verify_backup(monkeypatch, conn)

    assert result.success is True
    assert result.token == "session-token"
    mixin.create_session.assert_called_once_with(_ADMIN_ID)
    row = _row(conn)
    assert row["totp_secret"] == old_secret
    assert row["backup_codes_hash"] == json.dumps([_digest(_OTHER_BACKUP_CODE)])
    assert row["last_login"] is not None
