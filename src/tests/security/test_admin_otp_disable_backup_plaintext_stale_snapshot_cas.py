"""Admin OTP disable via backup code must not burn/revoke on a rotated secret.

``OTPSetupMixin.disable_otp`` verified a presented backup code against the
snapshot read during password verification, but its single-use burn writes
(hashed and legacy-plaintext branches) re-asserted only the backup blob --
neither secret column. On a legacy row whose active secret sits in the
plaintext ``totp_secret`` column (encrypted empty), a sibling rotating only
``totp_secret`` between the verification read and the burn left the backup
predicate satisfied: the stale caller burned a backup code of the new
credential, deleted every session of the new credential (the session
revocation runs before the final disable write), and only then failed the
final both-secret CAS. Mirrors the sibling fixes in the TOTP claim / final
disable, ``verify_otp``, ``verify_otp_setup``, ``begin_otp_setup``, the
login-path install and ``regenerate_backup_codes``: re-assert both secret
columns of the verified snapshot in the burn; the backup-blob predicate
stays last so existing fake-DB doubles keyed on the final parameter keep
working.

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

_ADMIN_ID = 173_044
_PASSWORD_HASH = "argon2id$v=19$m=65536$testsalt$testhash"
_BACKUP_CODE = "DEADBEEF"
_OTHER_BACKUP_CODE = "ABCDEF01"


def _digest(code):
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


def _connection(old_secret, backup_codes_hash=None, backup_codes=None):
    conn = sqlite3.connect(":memory:")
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
        f"({_ADMIN_ID}, ?, ?, NULL, 1, 0, ?, ?, NULL, NULL)",
        (_PASSWORD_HASH, old_secret, backup_codes, backup_codes_hash),
    )
    conn.execute("INSERT INTO admin_sessions VALUES (1, ?)", (_ADMIN_ID,))
    conn.commit()
    return conn


class _RealDB:
    """Real sqlite handle delegating fetch_one/execute."""

    def __init__(self, conn):
        self.conn = conn

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        return self.conn.execute(sql, tuple(params))


def _disable(monkeypatch, conn, rotate_before_burn=None):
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
        if rotate_before_burn is not None:
            # Sibling-worker change lands AFTER this snapshot read and
            # BEFORE the backup-code burn; the stale snapshot is still
            # handed back, exactly like a real raced read.
            conn.execute(
                "UPDATE admin_users SET totp_secret = ? WHERE id = ?",
                (rotate_before_burn, _ADMIN_ID),
            )
            conn.commit()
        return True, row, ""

    monkeypatch.setattr(osm, "_verify_admin_password", fake_verify)
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = _RealDB(conn)
    return mixin.disable_otp(_ADMIN_ID, "current-password", _BACKUP_CODE)


def _row(conn):
    return dict(
        conn.execute(
            "SELECT totp_secret, totp_secret_encrypted, totp_enabled, "
            "must_setup_otp, backup_codes, backup_codes_hash "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _session_count(conn):
    return conn.execute("SELECT COUNT(*) FROM admin_sessions").fetchone()[0]


def test_disable_hashed_backup_burn_denies_when_plaintext_rotates(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    blob = json.dumps([_digest(_BACKUP_CODE), _digest(_OTHER_BACKUP_CODE)])
    conn = _connection(old_secret, backup_codes_hash=blob)

    ok, _message = _disable(monkeypatch, conn, rotate_before_burn=other_secret)

    assert ok is False
    row = _row(conn)
    # The rotated secret survives untouched: no backup code was burned and
    # no session was revoked on behalf of the refused disable.
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["backup_codes_hash"] == blob
    assert _session_count(conn) == 1


def test_disable_plaintext_backup_burn_denies_when_plaintext_rotates(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    plaintext = f"AAAAAAAA,{_BACKUP_CODE},{_OTHER_BACKUP_CODE}"
    conn = _connection(old_secret, backup_codes=plaintext)

    ok, _message = _disable(monkeypatch, conn, rotate_before_burn=other_secret)

    assert ok is False
    row = _row(conn)
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["backup_codes"] == plaintext
    assert _session_count(conn) == 1


def test_disable_via_hashed_backup_succeeds_when_snapshot_current(monkeypatch):
    old_secret = pyotp.random_base32()
    blob = json.dumps([_digest(_BACKUP_CODE), _digest(_OTHER_BACKUP_CODE)])
    conn = _connection(old_secret, backup_codes_hash=blob)

    ok, _message = _disable(monkeypatch, conn)

    assert ok is True
    row = _row(conn)
    assert row["totp_secret"] is None
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 0
    assert row["must_setup_otp"] == 1
    assert row["backup_codes_hash"] is None
    assert _session_count(conn) == 0
