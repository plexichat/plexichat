"""Admin backup-code regeneration must not mint codes over a rotated secret.

``OTPSetupMixin.regenerate_backup_codes`` CAS-bound its recovery-code
rewrite to the verified password hash and ``totp_enabled = 1`` only. A
sibling worker that disabled OTP and re-confirmed a NEW TOTP secret
between the password-verify read and the write ends enabled=1 with the
password unchanged, so the stale caller's freshly minted recovery codes
were installed over the new second factor -- and disclosed to the stale
caller. Mirrors the begin-setup / login-path secret installs: re-assert
both secret columns of the verified snapshot and fail closed (disclosing
no codes) on zero or unreportable rowcount.

The concurrent rotation is injected deterministically inside the stubbed
password-verify step (the verified snapshot is returned, then the sibling
change lands before the UPDATE) against a real sqlite row -- no sleeps
or wall-clock timing.
"""

import json
import sqlite3

import pytest

from src.core.admin.auth import otp_setup_mixin as osm

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_017
_OLD_HASH = "hash_old"
_OLD_ENCRYPTED = "enc_old_secret"
_OTHER_ENCRYPTED = "enc_other_secret"
_OTHER_PLAINTEXT = "OTHERPLAINTEXT"
_OLD_CODES_JSON = '["old-code-hash"]'
_OTHER_CODES_JSON = '["other-code-hash"]'


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE admin_users ("
        "id INTEGER PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT, "
        "created_at INTEGER, last_login INTEGER, totp_enabled INTEGER, "
        "must_setup_otp INTEGER, backup_codes TEXT, totp_secret TEXT, "
        "totp_secret_encrypted TEXT, backup_codes_hash TEXT, "
        "otp_last_used_code TEXT, otp_last_used_at INTEGER)"
    )
    # Enabled OTP on the old secret with its recovery codes installed.
    conn.execute(
        "INSERT INTO admin_users VALUES "
        f"({_ADMIN_ID}, 'admin', 'a@example.com', ?, 1, 2, 1, 0, NULL, NULL, ?, ?, NULL, NULL)",
        (_OLD_HASH, _OLD_ENCRYPTED, _OLD_CODES_JSON),
    )
    conn.commit()
    return conn


def _snapshot():
    return {
        "username": "admin",
        "email": "a@example.com",
        "password_hash": _OLD_HASH,
        "created_at": 1,
        "last_login": 2,
        "totp_enabled": 1,
        "must_setup_otp": 0,
        "backup_codes": None,
        "totp_secret": None,
        "totp_secret_encrypted": _OLD_ENCRYPTED,
        "backup_codes_hash": _OLD_CODES_JSON,
    }


class _RealDB:
    """Real sqlite handle passed straight through to the mixin."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=()):
        return self.conn.execute(sql, tuple(params))


class _AmbiguousCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _AmbiguousRowcountDB(_RealDB):
    """Reports a broken/unknown rowcount for the recovery-code write only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        if "SET backup_codes = NULL, backup_codes_hash = ?" in sql:
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


class _Harness(osm.OTPSetupMixin):
    def __init__(self, db):
        self._db = db


def _row(conn):
    return dict(
        conn.execute(
            "SELECT password_hash, totp_enabled, totp_secret, "
            "totp_secret_encrypted, backup_codes, backup_codes_hash "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _regenerate(monkeypatch, db, rotate, conn=None):
    """Run regenerate_backup_codes with verify stubbed; rotate mid-call."""
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)

    def _verify(_db, _admin_id, _password):
        snapshot = _snapshot()
        if rotate is not None and conn is not None:
            # Sibling-worker change lands AFTER this call's snapshot read
            # and BEFORE its UPDATE; the stale snapshot is still handed
            # back, exactly like a real raced SELECT would.
            if rotate == "secret":
                # Sibling re-confirmed a different TOTP secret: enabled
                # stays 1 and the password is unchanged, only the secret
                # (and its recovery codes) moved.
                conn.execute(
                    "UPDATE admin_users SET totp_secret_encrypted = ?, "
                    "backup_codes_hash = ? WHERE id = ?",
                    (_OTHER_ENCRYPTED, _OTHER_CODES_JSON, _ADMIN_ID),
                )
            else:  # "plaintext": legacy plaintext column rotated
                conn.execute(
                    "UPDATE admin_users SET totp_secret = ? WHERE id = ?",
                    (_OTHER_PLAINTEXT, _ADMIN_ID),
                )
            conn.commit()
        return True, snapshot, ""

    monkeypatch.setattr(osm, "_verify_admin_password", _verify)
    return _Harness(db).regenerate_backup_codes(_ADMIN_ID, "pw")


@pytest.mark.parametrize("rotate", ["secret", "plaintext"])
def test_regenerate_denies_when_secret_rotates_mid_call(monkeypatch, rotate):
    conn = _connection()
    ok, codes, message = _regenerate(monkeypatch, _RealDB(conn), rotate, conn=conn)

    assert ok is False
    assert codes == []
    assert message == "OTP state changed concurrently; retry"
    row = _row(conn)
    # The rotated account state survives untouched: no fresh recovery
    # codes were installed (or disclosed) under the new second factor.
    assert row["password_hash"] == _OLD_HASH
    assert row["totp_enabled"] == 1
    if rotate == "secret":
        assert row["totp_secret_encrypted"] == _OTHER_ENCRYPTED
        assert row["backup_codes_hash"] == _OTHER_CODES_JSON
    else:
        assert row["totp_secret"] == _OTHER_PLAINTEXT
        assert row["totp_secret_encrypted"] == _OLD_ENCRYPTED
        assert row["backup_codes_hash"] == _OLD_CODES_JSON


@pytest.mark.parametrize("rowcount", [None, -1, 0])
def test_regenerate_denies_on_unreportable_rowcount(monkeypatch, rowcount):
    conn = _connection()
    before = _row(conn)
    ok, codes, _message = _regenerate(
        monkeypatch, _AmbiguousRowcountDB(conn, rowcount), rotate=None
    )

    assert ok is False
    assert codes == []
    assert _row(conn) == before


def test_regenerate_installs_codes_when_snapshot_current(monkeypatch):
    conn = _connection()
    ok, codes, message = _regenerate(monkeypatch, _RealDB(conn), rotate=None)

    assert ok is True
    assert message == "Backup codes regenerated"
    assert len(codes) == 10
    assert len(set(codes)) == 10
    row = _row(conn)
    assert row["password_hash"] == _OLD_HASH
    assert row["totp_enabled"] == 1
    assert row["totp_secret_encrypted"] == _OLD_ENCRYPTED
    assert row["totp_secret"] is None
    assert row["backup_codes"] is None
    assert json.loads(row["backup_codes_hash"]) != json.loads(_OLD_CODES_JSON)
    assert len(json.loads(row["backup_codes_hash"])) == 10
