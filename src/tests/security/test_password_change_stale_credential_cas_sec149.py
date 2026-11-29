"""Password change must not authorize against a stale credential snapshot.

``change_password`` selected ``password_hash``, verified the current password
against that snapshot and then wrote the new hash with an unconditional
``UPDATE ... WHERE id``. A sibling worker that rotated the credential between
the read and the write used to be ignored: the stale verification still
overwrote the freshly rotated hash (and cleared its backup codes). The write
now re-asserts the exact verified hash in its WHERE and denies when the CAS
matches no row.

The tests use an in-memory SQLite database and inject the concurrent rotation
deterministically between the read and the write -- no sleeps or wall-clock
timing.
"""

import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import InvalidCredentialsError
from src.core.auth.managers import password as password_module
from src.core.auth.managers.password import PasswordMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_USER_ID = 149_001
_OLD_HASH = "hash_old"
_ROTATED_HASH = "hash_rotated"
_NEW_HASH = "hash_new"
_OLD_CODES = '["old-code-hash"]'


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE auth_users (
            id INTEGER PRIMARY KEY, password_hash TEXT, backup_codes_hash TEXT,
            username TEXT);
        CREATE TABLE auth_sessions (
            id INTEGER PRIMARY KEY, user_id INTEGER, revoked INTEGER);
        CREATE TABLE auth_devices (
            id INTEGER PRIMARY KEY, user_id INTEGER,
            trusted INTEGER, trusted_at INTEGER);
        CREATE TABLE auth_email_tokens (
            id INTEGER PRIMARY KEY, user_id INTEGER, token_type TEXT, used INTEGER);
        CREATE TABLE app_oauth_tokens (
            id INTEGER PRIMARY KEY, user_id INTEGER, revoked INTEGER);
        CREATE TABLE app_oauth_codes (
            id INTEGER PRIMARY KEY, user_id INTEGER, used INTEGER);
        CREATE TABLE admin_sessions (
            id INTEGER PRIMARY KEY, admin_id INTEGER);
        CREATE TABLE admin_users (
            id INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE auth_2fa_challenges (
            id INTEGER PRIMARY KEY, user_id INTEGER, used INTEGER);
        """
    )
    conn.execute(
        "INSERT INTO auth_users VALUES (?, ?, ?, ?)",
        (_USER_ID, _OLD_HASH, _OLD_CODES, "user149"),
    )
    conn.execute("INSERT INTO auth_sessions VALUES (1, ?, 0)", (_USER_ID,))
    conn.execute("INSERT INTO auth_devices VALUES (1, ?, 1, 123)", (_USER_ID,))
    conn.execute(
        "INSERT INTO auth_email_tokens VALUES (1, ?, 'reset_password', 0)",
        (_USER_ID,),
    )
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling-worker rotation."""

    def __init__(self, conn, rotate):
        self.conn = conn
        self.rotate = rotate
        self.rotated = False

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and "FROM auth_users" in sql
            and "password_hash" in sql
        ):
            # The concurrent rotation lands AFTER change_password's snapshot
            # read and BEFORE its UPDATE. We still hand back the stale row.
            self.rotated = True
            self.conn.execute(
                "UPDATE auth_users SET password_hash = ? WHERE id = ?",
                (_ROTATED_HASH, params[0]),
            )
            self.conn.commit()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    # change_password wraps the OAuth revokes, the CAS write and every
    # session/device/token revoke in one transaction; wire the real sqlite
    # handle so the rollback path is exercised, not stubbed.
    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()


class _Crypto:
    @staticmethod
    def verify_password(password, stored_hash):
        return password == "OldPass123!" and stored_hash == _OLD_HASH

    @staticmethod
    def hash_password(password):
        return _NEW_HASH


class _Harness(PasswordMixin):
    """Only the collaborators change_password actually touches."""

    def __init__(self, db):
        self._db = db
        self._config = {}
        self.crypto = _Crypto()

    def _ensure_trusted_device_columns(self):
        return None

    def _log_audit(self, *args, **kwargs):
        return None


def _run_change(rotate):
    conn = _connection()
    harness = _Harness(_RacingDB(conn, rotate))
    with (
        patch.object(
            password_module,
            "validate_pwd",
            return_value=SimpleNamespace(valid=True, issues=[]),
        ),
        patch.object(password_module, "invalidate_pattern"),
        patch.object(password_module, "close_user_gateway_connections"),
        patch("src.core.events.gateway_emit.emit_security_alert"),
    ):
        try:
            result = harness.change_password(_USER_ID, "OldPass123!", "NewSecure456!")
            error = None
        except InvalidCredentialsError as exc:
            result = None
            error = exc
    return conn, result, error


def _row(conn):
    return conn.execute(
        "SELECT password_hash, backup_codes_hash FROM auth_users WHERE id = ?",
        (_USER_ID,),
    ).fetchone()


def test_stale_password_snapshot_denies_change():
    """A rotation between the read and the write must not be overwritten."""
    conn, result, error = _run_change(rotate=True)
    assert result is None
    assert isinstance(error, InvalidCredentialsError)
    row = _row(conn)
    assert row["password_hash"] == _ROTATED_HASH
    assert row["backup_codes_hash"] == _OLD_CODES
    # No credential-transition side effect may fire for a denied change.
    assert conn.execute("SELECT revoked FROM auth_sessions").fetchone()["revoked"] == 0
    assert conn.execute("SELECT trusted FROM auth_devices").fetchone()["trusted"] == 1
    assert conn.execute("SELECT used FROM auth_email_tokens").fetchone()["used"] == 0
    conn.close()


def test_change_succeeds_when_credential_unchanged():
    """The CAS still matches (and rotates) the row in the normal case."""
    conn, result, error = _run_change(rotate=False)
    assert error is None
    assert result is True
    row = _row(conn)
    assert row["password_hash"] == _NEW_HASH
    assert row["backup_codes_hash"] is None
    assert conn.execute("SELECT revoked FROM auth_sessions").fetchone()["revoked"] == 1
    assert conn.execute("SELECT trusted FROM auth_devices").fetchone()["trusted"] == 0
    assert conn.execute("SELECT used FROM auth_email_tokens").fetchone()["used"] == 1
    conn.close()


def test_conditional_update_requires_affirmative_rowcount():
    """Unknown / negative rowcounts must never count as a successful CAS."""

    class _Cursor:
        def __init__(self, rowcount):
            self.rowcount = rowcount

    for rc in (None, -1, 0, True):
        assert password_module._conditional_update_consumed(_Cursor(rc)) is False
    assert password_module._conditional_update_consumed(_Cursor(1)) is True
