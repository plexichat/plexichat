"""Admin OTP disable must not clear a rotated plaintext secret.

``OTPSetupMixin.disable_otp`` verified the presented code against the
snapshot secret read during password verification, but both its single-use
claim and its final disable write re-asserted only
``totp_secret_encrypted``. On a legacy row whose active secret sits in the
plaintext ``totp_secret`` column (encrypted empty), a sibling rotating only
the plaintext secret between the read and either write left the encrypted
predicate (``'' = ''``) satisfied: the stale caller claimed the window over
the new second factor and then cleared it. Mirrors the sibling fixes in
``verify_otp``, ``verify_otp_setup``, ``begin_otp_setup``, the login-path
install and ``regenerate_backup_codes``: re-assert both secret columns of
the verified snapshot (encrypted/password predicates stay last so existing
fake-DB doubles keyed on the final parameter keep working).

The concurrent rotations are injected deterministically against a real
sqlite row -- before the claim (inside the stubbed password-verification
snapshot read) and after the claim lands but before the final disable --
with no sleeps or wall-clock timing.
"""

import datetime
import sqlite3

import pyotp
import pytest

from src.core.admin.auth import otp_setup_mixin as osm
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_043
_FROZEN_INSTANT = datetime.datetime(2026, 1, 1, 12, 0, 0)
_PASSWORD_HASH = "argon2id$v=19$m=65536$testsalt$testhash"


def _connection(old_secret):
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
        f"({_ADMIN_ID}, ?, ?, NULL, 1, 0, NULL, NULL, NULL, NULL)",
        (_PASSWORD_HASH, old_secret),
    )
    conn.execute(
        "INSERT INTO admin_sessions VALUES (1, ?)", (_ADMIN_ID,)
    )
    conn.commit()
    return conn


class _RealDB:
    """Real sqlite handle; optionally rotates the plaintext secret mid-call."""

    def __init__(self, conn, rotate_after_claim=None):
        self.conn = conn
        self.rotate_after_claim = rotate_after_claim
        self._rotated_after_claim = False

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        cursor = self.conn.execute(sql, tuple(params))
        if (
            self.rotate_after_claim is not None
            and not self._rotated_after_claim
            and "otp_last_used_code = ?" in sql
            and getattr(cursor, "rowcount", 0) == 1
        ):
            # Sibling-worker change lands AFTER the single-use claim
            # consumed the window and BEFORE the final disable write.
            self._rotated_after_claim = True
            self.conn.execute(
                "UPDATE admin_users SET totp_secret = ? WHERE id = ?",
                (self.rotate_after_claim, _ADMIN_ID),
            )
            self.conn.commit()
        return cursor


def _disable(monkeypatch, conn, db, old_secret, rotate_before_claim=None):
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
        if rotate_before_claim is not None:
            # Sibling-worker change lands AFTER this snapshot read and
            # BEFORE the claim; the stale snapshot is still handed back,
            # exactly like a real raced read followed by verification.
            conn.execute(
                "UPDATE admin_users SET totp_secret = ? WHERE id = ?",
                (rotate_before_claim, _ADMIN_ID),
            )
            conn.commit()
        return True, row, ""

    monkeypatch.setattr(osm, "_verify_admin_password", fake_verify)
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = db
    with frozen_totp_time(_FROZEN_INSTANT):
        return mixin.disable_otp(
            _ADMIN_ID, "current-password", pyotp.TOTP(old_secret).now()
        )


def _row(conn):
    return dict(
        conn.execute(
            "SELECT totp_secret, totp_secret_encrypted, totp_enabled, "
            "must_setup_otp, otp_last_used_code "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _session_count(conn):
    return conn.execute("SELECT COUNT(*) FROM admin_sessions").fetchone()[0]


def test_disable_claim_denies_when_plaintext_secret_rotates_before_claim(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    conn = _connection(old_secret)

    ok, _message = _disable(
        monkeypatch,
        conn,
        _RealDB(conn),
        old_secret,
        rotate_before_claim=other_secret,
    )

    assert ok is False
    row = _row(conn)
    # The rotated secret survives untouched: the stale caller neither
    # claimed the window over it nor disabled it, and no session was
    # revoked on behalf of the refused disable.
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["otp_last_used_code"] is None
    assert _session_count(conn) == 1


def test_disable_final_write_denies_when_plaintext_rotates_after_claim(monkeypatch):
    old_secret = pyotp.random_base32()
    other_secret = pyotp.random_base32()
    assert other_secret != old_secret
    conn = _connection(old_secret)

    ok, _message = _disable(
        monkeypatch,
        conn,
        _RealDB(conn, rotate_after_claim=other_secret),
        old_secret,
    )

    assert ok is False
    row = _row(conn)
    # The claim landed before the rotation, but the final credential
    # transition must still refuse to clear the new second factor.
    assert row["totp_secret"] == other_secret
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 1
    assert row["must_setup_otp"] == 0


def test_disable_succeeds_when_snapshot_current(monkeypatch):
    old_secret = pyotp.random_base32()
    conn = _connection(old_secret)

    ok, _message = _disable(monkeypatch, conn, _RealDB(conn), old_secret)

    assert ok is True
    row = _row(conn)
    assert row["totp_secret"] is None
    assert row["totp_secret_encrypted"] is None
    assert row["totp_enabled"] == 0
    assert row["must_setup_otp"] == 1
    assert row["otp_last_used_code"] is not None
    assert _session_count(conn) == 0
