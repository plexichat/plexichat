"""Admin OTP setup confirmation must not enable a rotated plaintext secret.

``OTPMixin.verify_otp_setup`` verified the presented code against the
snapshot secret read from ``admin_users``, but both writes it then made --
the single-use claim and the enable + backup-code install -- re-asserted
only ``totp_secret_encrypted``. On a legacy row whose pending secret sits
in the plaintext ``totp_secret`` column (encrypted empty), a sibling
worker rotating only the plaintext secret between the read and the writes
left the encrypted predicate (``'' = ''``) satisfied: the stale caller
claimed the window, enabled OTP, installed its fresh recovery codes over
the new pending secret, and was minted a session. Mirrors the sibling
fixes in ``begin_otp_setup``, the login-path install and
``regenerate_backup_codes``: re-assert both secret columns of the verified
snapshot and fail closed on zero or unreportable rowcount.

The concurrent rotation is injected deterministically inside the stubbed
snapshot read (the snapshot is returned, then the sibling change lands
before the UPDATEs) against a real sqlite row -- no sleeps or wall-clock
timing.
"""

import datetime
import json
import sqlite3
from unittest.mock import MagicMock

import pyotp
import pytest

from src.core.admin.auth import otp_mixin as om
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_041
_FROZEN_INSTANT = datetime.datetime(2026, 1, 1, 12, 0, 0)


def _connection(old_secret):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE admin_users ("
        "id INTEGER PRIMARY KEY, totp_secret TEXT, "
        "totp_secret_encrypted TEXT, totp_enabled INTEGER, "
        "must_setup_otp INTEGER, backup_codes TEXT, backup_codes_hash TEXT, "
        "otp_last_used_code TEXT, otp_last_used_at INTEGER)"
    )
    conn.execute(
        "CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER)"
    )
    # Legacy pending setup: plaintext secret only, OTP not yet enabled.
    conn.execute(
        "INSERT INTO admin_users VALUES "
        f"({_ADMIN_ID}, ?, NULL, 0, 1, NULL, NULL, NULL, NULL)",
        (old_secret,),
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
            # and BEFORE its UPDATEs; the stale snapshot is still handed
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
            "must_setup_otp, backup_codes, backup_codes_hash, "
            "otp_last_used_code, otp_last_used_at "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _confirm(monkeypatch, db, old_secret):
    mixin = _mixin(monkeypatch, db)
    with frozen_totp_time(_FROZEN_INSTANT):
        result = mixin.verify_otp_setup(
            _ADMIN_ID, pyotp.TOTP(old_secret).now(), "challenge"
        )
    return mixin, result


def test_setup_enable_denies_when_plaintext_secret_rotates_mid_call(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    conn = _connection(old_secret)

    mixin, result = _confirm(
        monkeypatch, _RealDB(conn, rotate_to=other_secret), old_secret
    )

    assert result.success is False
    assert result.token is None
    mixin.create_session.assert_not_called()
    row = _row(conn)
    # The rotated pending secret survives untouched: OTP was not enabled,
    # no recovery codes were installed, and the single-use window was not
    # consumed, all over the new second factor.
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 0
    assert row["must_setup_otp"] == 1
    assert row["backup_codes"] is None
    assert row["backup_codes_hash"] is None
    assert row["otp_last_used_code"] is None
    assert row["otp_last_used_at"] is None


def test_setup_enable_installs_backup_codes_when_snapshot_current(monkeypatch):
    old_secret = pyotp.random_base32()
    conn = _connection(old_secret)

    mixin, result = _confirm(monkeypatch, _RealDB(conn), old_secret)

    assert result.success is True
    assert result.token == "session-token"
    mixin.create_session.assert_called_once_with(_ADMIN_ID)
    row = _row(conn)
    assert row["totp_secret"] == old_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["must_setup_otp"] == 0
    assert row["backup_codes"] is None
    assert len(json.loads(row["backup_codes_hash"])) == 10
    assert row["otp_last_used_code"] is not None
