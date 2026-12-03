"""disable_2fa must not act on a stale credential snapshot (TOCTOU).

The manager reads ``password_hash`` and ``totp_secret_encrypted`` in one
SELECT, verifies the password and TOTP code against that snapshot, and then
writes in a separate statement. A sibling worker that rotates either
credential between the read and the write used to be ignored: a code for the
OLD secret (or the OLD password) could disable 2FA on the account's CURRENT
credentials. The write now re-asserts both values in its WHERE and denies on
zero matched rows.

The tests below use an in-memory SQLite database and inject the concurrent
rotation deterministically between the read and the write -- no sleeps or
wall-clock timing.
"""

import sqlite3
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import AuthError
from src.core.auth.managers.twofactor import TwoFactorMixin
from src.core.auth import totp as totp_module

pytestmark = [pytest.mark.unit, pytest.mark.security]

_USER_ID = 128_001
_OLD_HASH = "hash_old"
_NEW_HASH = "hash_new"
_OLD_SECRET = "secret_old"
_NEW_SECRET = "secret_new"
_OLD_CODES = '["old-code-hash"]'
_NEW_CODES = '["new-code-hash"]'


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, password_hash TEXT, "
        "totp_secret_encrypted TEXT, totp_enabled INTEGER, "
        "backup_codes_hash TEXT)"
    )
    conn.execute(
        "CREATE TABLE auth_sessions ("
        "id INTEGER PRIMARY KEY, user_id INTEGER, revoked INTEGER)"
    )
    conn.execute(
        "INSERT INTO auth_users VALUES (?, ?, ?, ?, ?)",
        (_USER_ID, _OLD_HASH, _OLD_SECRET, 1, _OLD_CODES),
    )
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling-worker rotation."""

    def __init__(self, conn, rotate):
        self.conn = conn
        self.rotate = rotate  # None | "secret" | "password"
        self.rotated = False

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and isinstance(sql, str)
            and "password_hash, totp_secret_encrypted, totp_enabled" in sql
        ):
            # The concurrent change lands AFTER disable_2fa's snapshot read
            # and BEFORE its UPDATE. We still hand back the stale row.
            self.rotated = True
            if self.rotate == "secret":
                self.conn.execute(
                    "UPDATE auth_users SET totp_secret_encrypted = ?, "
                    "backup_codes_hash = ? WHERE id = ?",
                    (_NEW_SECRET, _NEW_CODES, params[0]),
                )
            else:
                self.conn.execute(
                    "UPDATE auth_users SET password_hash = ? WHERE id = ?",
                    (_NEW_HASH, params[0]),
                )
            self.conn.commit()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)


class _Crypto:
    @staticmethod
    def verify_password(password, stored_hash):
        return True


class _Harness(TwoFactorMixin):
    """Only the collaborators disable_2fa actually touches."""

    def __init__(self, db):
        self._db = db
        self._config = {}
        self.crypto = _Crypto()

    def _check_and_record_2fa_attempt(
        self, user_id, max_attempts=5, window_seconds=300
    ):
        return None

    def _log_audit(self, *args, **kwargs):
        return None

    # disable_2fa folds the OAuth-code/token revokes and trusted-device
    # invalidation into the same credential transition as the CAS write. This
    # harness exercises the CAS only, so record those revokes as no-ops here
    # rather than letting them fall through to the protocol's raising stubs.
    def _revoke_oauth_codes(self, user_id):
        return None

    def _revoke_oauth_tokens(self, user_id):
        return None

    def _invalidate_trusted_devices(self, user_id):
        return None


def _run_disable(rotate):
    conn = _connection()
    harness = _Harness(_RacingDB(conn, rotate))
    with (
        patch.object(totp_module, "decrypt_totp_secret", return_value=_OLD_SECRET),
        patch.object(totp_module, "verify_totp_code", return_value=True),
        patch("src.core.auth.managers.twofactor.invalidate_pattern"),
    ):
        try:
            result = harness.disable_2fa(_USER_ID, "pw", "123456")
            error = None
        except AuthError as exc:
            result = None
            error = exc
    return conn, result, error


def _row(conn):
    return conn.execute(
        "SELECT password_hash, totp_secret_encrypted, totp_enabled, "
        "backup_codes_hash FROM auth_users WHERE id = ?",
        (_USER_ID,),
    ).fetchone()


def test_stale_totp_secret_snapshot_denies_disable():
    """A code for the old secret cannot disable 2FA after a rotation."""
    conn, result, error = _run_disable("secret")
    assert result is None
    assert isinstance(error, AuthError)
    row = _row(conn)
    assert row["totp_enabled"] == 1
    assert row["totp_secret_encrypted"] == _NEW_SECRET
    assert row["backup_codes_hash"] == _NEW_CODES
    conn.close()


def test_stale_password_snapshot_denies_disable():
    """A stale password check cannot authorize a disable after a reset."""
    conn, result, error = _run_disable("password")
    assert result is None
    assert isinstance(error, AuthError)
    row = _row(conn)
    assert row["totp_enabled"] == 1
    assert row["password_hash"] == _NEW_HASH
    conn.close()


def test_disable_succeeds_when_credentials_unchanged():
    """The CAS still matches (and clears) the row in the normal case."""
    conn, result, error = _run_disable(None)
    assert error is None
    assert result is True
    row = _row(conn)
    assert row["totp_enabled"] == 0
    assert row["totp_secret_encrypted"] is None
    assert row["backup_codes_hash"] is None
    conn.close()
