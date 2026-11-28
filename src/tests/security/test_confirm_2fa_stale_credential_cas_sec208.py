"""confirm_2fa must not enable 2FA on a stale TOTP secret snapshot (TOCTOU).

The manager reads ``totp_secret_encrypted``, verifies the presented code
against that snapshot, and then flips ``totp_enabled`` in a separate UPDATE.
A sibling worker that re-enrols (``setup_2fa`` rotates the secret) or
disables 2FA between the read and the write used to be ignored: a code for
the OLD secret could enable 2FA on the account's CURRENT (or NULL) secret,
so the authorization decision rested on a stale snapshot. The write now
re-asserts the exact verified secret in its WHERE and denies on zero matched
rows (unknown or boolean rowcounts deny as well).

The rotation is injected deterministically with an in-memory SQLite handle:
it lands after the snapshot read and before the UPDATE. No sleeps or clocks.
"""

import sqlite3
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import AuthError
from src.core.auth.managers.twofactor import TwoFactorMixin
from src.core.auth import totp as totp_module

pytestmark = [pytest.mark.unit, pytest.mark.security]

_USER_ID = 208_001
_OLD_SECRET = "ENC:secret-v1"
_NEW_SECRET = "ENC:secret-v2"


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, totp_secret_encrypted TEXT, totp_enabled INTEGER)"
    )
    conn.execute(
        "CREATE TABLE auth_sessions ("
        "id INTEGER PRIMARY KEY, user_id INTEGER, revoked INTEGER)"
    )
    conn.execute("INSERT INTO auth_users VALUES (?, ?, ?)", (_USER_ID, _OLD_SECRET, 0))
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling 2FA re-enrolment."""

    def __init__(self, conn, rotate=False):
        self.conn = conn
        self.rotate = rotate
        self.rotated = False

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and isinstance(sql, str)
            and "SELECT totp_secret_encrypted FROM auth_users" in sql
        ):
            self.rotated = True
            # Concurrent setup_2fa(): the secret just verified is no longer
            # the account's current second factor.
            self.conn.execute(
                "UPDATE auth_users SET totp_secret_encrypted = ? WHERE id = ?",
                (_NEW_SECRET, params[0]),
            )
            self.conn.commit()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)


class _CursorStub:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _RowCountDB(_RacingDB):
    """Returns an untrustworthy rowcount for the enabling UPDATE only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn, False)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        if isinstance(sql, str) and "SET totp_enabled = 1" in sql:
            return _CursorStub(self.rowcount)
        return super().execute(sql, params)


class _Harness(TwoFactorMixin):
    """Only the collaborators confirm_2fa actually touches."""

    def __init__(self, db):
        self._db = db
        self._config = {}

    def _check_and_record_2fa_attempt(
        self, user_id, max_attempts=5, window_seconds=300
    ):
        return None

    def _invalidate_trusted_devices(self, user_id):
        return None

    def _log_audit(self, *args, **kwargs):
        return None


def _run_confirm(db):
    harness = _Harness(db)
    with patch.object(
        totp_module, "decrypt_totp_secret", return_value=_OLD_SECRET
    ), patch.object(
        totp_module, "verify_totp_code", return_value=True
    ), patch(
        "src.core.auth.managers.twofactor.invalidate_pattern"
    ), patch(
        "src.core.auth.managers.twofactor.close_user_gateway_connections"
    ):
        try:
            result = harness.confirm_2fa(_USER_ID, "123456")
            error = None
        except AuthError as exc:
            result = None
            error = exc
    return result, error


def _row(conn):
    return conn.execute(
        "SELECT totp_secret_encrypted, totp_enabled FROM auth_users WHERE id = ?",
        (_USER_ID,),
    ).fetchone()


def test_stale_secret_snapshot_denies_enable():
    """A code for the old secret cannot enable 2FA after a re-enrolment."""
    conn = _connection()
    result, error = _run_confirm(_RacingDB(conn, rotate=True))
    assert result is None
    assert isinstance(error, AuthError)
    row = _row(conn)
    assert row["totp_enabled"] == 0
    assert row["totp_secret_encrypted"] == _NEW_SECRET
    conn.close()


@pytest.mark.parametrize("rowcount", [0, None, -1, True])
def test_unknown_or_bool_rowcount_denies_enable(rowcount):
    """Zero/unknown/boolean rowcounts are never treated as a successful CAS."""
    conn = _connection()
    result, error = _run_confirm(_RowCountDB(conn, rowcount))
    assert result is None
    assert isinstance(error, AuthError)
    assert _row(conn)["totp_enabled"] == 0
    conn.close()


def test_confirm_succeeds_when_secret_unchanged():
    """The CAS still matches in the normal case."""
    conn = _connection()
    result, error = _run_confirm(_RacingDB(conn, rotate=False))
    assert error is None
    assert result is True
    row = _row(conn)
    assert row["totp_enabled"] == 1
    assert row["totp_secret_encrypted"] == _OLD_SECRET
    conn.close()
