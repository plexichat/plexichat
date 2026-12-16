"""Admin OTP disable must roll back its burn/session eviction on a lost CAS.

``OTPSetupMixin.disable_otp`` verified the password against a snapshot read,
then -- in autocommit, one statement at a time -- claimed the TOTP window or
burned the presented backup code (both writes are bound only to the two
secret columns), deleted every ``admin_sessions`` row, and only then ran the
final disable CAS re-asserting the verified secret AND password. A sibling
rotating only the password between the verification read and the final CAS
left every secret-bound intermediate write satisfied: the stale caller burned
a backup code (or consumed the TOTP window) and deleted every session of the
NEW credential, and only then failed the final CAS, leaving OTP enabled on a
credential whose sessions and recovery code had already been destroyed by a
refused disable. The claim, burn, session eviction and final write now run in
one transaction (mirroring the user-facing ``disable_2fa``) and roll back on
any refusal, so a lost race leaves the rotated credential untouched.

The concurrent rotation is injected deterministically inside the stubbed
password-verification snapshot read against a real sqlite row -- no sleeps
or wall-clock timing.
"""

import hashlib
import json
import sqlite3

import pyotp
import pytest

from src.core.admin.auth import otp_setup_mixin as osm

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_045
_PASSWORD_HASH = "argon2id$v=19$m=65536$testsalt$testhash"
_ROTATED_PASSWORD_HASH = "argon2id$v=19$m=65536$rotatedsalt$rotatedhash"
_BACKUP_CODE = "DEADBEEF"
_OTHER_BACKUP_CODE = "ABCDEF01"


def _digest(code):
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


def _connection(old_secret, backup_codes_hash=None):
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE admin_users ("
        "id INTEGER PRIMARY KEY, password_hash TEXT, totp_secret TEXT, "
        "totp_secret_encrypted TEXT, totp_enabled INTEGER, must_setup_otp INTEGER, "
        "backup_codes TEXT, backup_codes_hash TEXT, "
        "otp_last_used_code TEXT, otp_last_used_at INTEGER)"
    )
    conn.execute(
        "CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER)"
    )
    # Legacy enabled row: plaintext secret only, encrypted empty.
    conn.execute(
        "INSERT INTO admin_users VALUES "
        f"({_ADMIN_ID}, ?, ?, NULL, 1, 0, NULL, ?, NULL, NULL)",
        (_PASSWORD_HASH, old_secret, backup_codes_hash),
    )
    conn.execute("INSERT INTO admin_sessions VALUES (1, ?)", (_ADMIN_ID,))
    return conn


class _RealDB:
    """Real sqlite handle with production-style transaction control."""

    def __init__(self, conn):
        self.conn = conn

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        return self.conn.execute(sql, tuple(params))

    def begin_transaction(self):
        self.conn.execute("BEGIN IMMEDIATE")

    def commit(self):
        self.conn.execute("COMMIT")

    def rollback(self):
        self.conn.execute("ROLLBACK")


def _disable(monkeypatch, conn, code, rotate_password=False):
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)
    monkeypatch.setattr(osm, "_check_admin_otp_budget", lambda *a, **k: True)
    monkeypatch.setattr(
        "src.core.admin.auth.helpers._check_otp_attempt_limit",
        lambda *a, **k: True,
    )

    def fake_verify(_db, admin_id, _password):
        row = dict(
            conn.execute(
                "SELECT password_hash, totp_secret, totp_secret_encrypted, "
                "totp_enabled, backup_codes, backup_codes_hash "
                "FROM admin_users WHERE id = ?",
                (admin_id,),
            ).fetchone()
        )
        if rotate_password:
            # Sibling-worker password rotation lands AFTER this snapshot
            # read; the stale snapshot is still handed back, exactly like a
            # real raced read. The TOTP secret is unchanged, so every
            # secret-bound intermediate write still matches.
            conn.execute(
                "UPDATE admin_users SET password_hash = ? WHERE id = ?",
                (_ROTATED_PASSWORD_HASH, _ADMIN_ID),
            )
        return True, row, ""

    monkeypatch.setattr(osm, "_verify_admin_password", fake_verify)
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = _RealDB(conn)
    return mixin.disable_otp(_ADMIN_ID, "current-password", code)


def _row(conn):
    return dict(
        conn.execute(
            "SELECT password_hash, totp_secret, totp_enabled, must_setup_otp, "
            "backup_codes_hash, otp_last_used_code "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _session_count(conn):
    return conn.execute("SELECT COUNT(*) FROM admin_sessions").fetchone()[0]


def test_disable_backup_burn_rolls_back_on_password_rotation(monkeypatch):
    old_secret = pyotp.random_base32()
    blob = json.dumps([_digest(_BACKUP_CODE), _digest(_OTHER_BACKUP_CODE)])
    conn = _connection(old_secret, backup_codes_hash=blob)

    ok, _message = _disable(monkeypatch, conn, _BACKUP_CODE, rotate_password=True)

    assert ok is False
    row = _row(conn)
    # The refused disable must leave the rotated credential untouched: the
    # password rotation survives, no backup code was burned, OTP stays
    # enabled and no session of the new credential was deleted.
    assert row["password_hash"] == _ROTATED_PASSWORD_HASH
    assert row["totp_secret"] == old_secret
    assert row["totp_enabled"] == 1
    assert row["backup_codes_hash"] == blob
    assert _session_count(conn) == 1
    conn.close()


def test_disable_totp_claim_rolls_back_on_password_rotation(monkeypatch):
    old_secret = pyotp.random_base32()
    conn = _connection(old_secret)
    code = pyotp.TOTP(old_secret).now()

    ok, _message = _disable(monkeypatch, conn, code, rotate_password=True)

    assert ok is False
    row = _row(conn)
    assert row["password_hash"] == _ROTATED_PASSWORD_HASH
    assert row["totp_enabled"] == 1
    # The single-use window claim was rolled back with the refused disable.
    assert row["otp_last_used_code"] is None
    assert _session_count(conn) == 1
    conn.close()


def test_disable_via_backup_succeeds_when_snapshot_current(monkeypatch):
    old_secret = pyotp.random_base32()
    blob = json.dumps([_digest(_BACKUP_CODE), _digest(_OTHER_BACKUP_CODE)])
    conn = _connection(old_secret, backup_codes_hash=blob)

    ok, _message = _disable(monkeypatch, conn, _BACKUP_CODE)

    assert ok is True
    row = _row(conn)
    assert row["password_hash"] == _PASSWORD_HASH
    assert row["totp_enabled"] == 0
    assert row["must_setup_otp"] == 1
    assert row["backup_codes_hash"] is None
    assert _session_count(conn) == 0
    conn.close()
