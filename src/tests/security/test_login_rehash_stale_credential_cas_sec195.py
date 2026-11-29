"""Login-time transparent rehash must not clobber a concurrent rotation.

``LoginMixin.login`` verifies the password against a snapshot of
``auth_users.password_hash`` and then opportunistically rehashes it with the
current pepper/params. That rehash used an unconditional
``UPDATE auth_users SET password_hash = ? WHERE id = ?``. A sibling worker that
rotated the credential between the read and that write had its new hash
overwritten with a hash of the OLD password: an attacker holding the old
password could defeat a victim's password change by racing a login. The write
now re-asserts the exact verified hash in its WHERE and denies the upgrade when
the CAS matches no row (or the driver cannot report an affirmative, non-bool
integer row count).

The tests use an in-memory SQLite database and inject the concurrent rotation
deterministically between the read and the write -- no sleeps or wall-clock
timing.
"""

import sqlite3

import pytest

from src.core.auth.exceptions import InvalidCredentialsError
from src.core.auth.managers.session.login import LoginMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_USER_ID = 195_001
_OLD_HASH = "hash_old_needs_rehash"
_ROTATED_HASH = "hash_rotated_by_victim"
_NEW_HASH = "hash_rehashed_current"
_PASSWORD = "OldPass123!"


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, "
        "email_index TEXT, deletion_status TEXT, account_locked INTEGER, "
        "locked_until INTEGER, email_verified INTEGER, totp_enabled INTEGER, "
        "email_encrypted TEXT, date_of_birth TEXT, account_type TEXT, "
        "permissions TEXT, created_at INTEGER, updated_at INTEGER, "
        "force_username_change INTEGER, failed_login_attempts INTEGER, "
        "age_verified INTEGER, last_login_at INTEGER)"
    )
    conn.execute(
        "INSERT INTO auth_users (id, username, password_hash, email_index, "
        "deletion_status, account_locked, locked_until, email_verified, "
        "totp_enabled, email_encrypted, date_of_birth, account_type, permissions, "
        "created_at, updated_at, force_username_change, failed_login_attempts, "
        "age_verified, last_login_at) VALUES (?, ?, ?, ?, 'active', 0, NULL, 1, 0, "
        "NULL, NULL, 'user', '{}', 1, 1, 0, 0, 0, NULL)",
        (_USER_ID, "victim", _OLD_HASH, "idx"),
    )
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling-worker credential rotation."""

    def __init__(self, conn, rotate=False):
        self.conn = conn
        self.rotate = rotate
        self.rotated = False
        self.statements = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and isinstance(sql, str)
            and "FROM auth_users" in sql
            and "username" in sql
        ):
            # Rotation lands AFTER login's verification snapshot and BEFORE its
            # rehash UPDATE. Hand back the stale row, like a real raced SELECT.
            self.rotated = True
            self.conn.execute(
                "UPDATE auth_users SET password_hash = ? WHERE id = ?",
                (_ROTATED_HASH, _USER_ID),
            )
            self.conn.commit()
        return dict(row) if row is not None else None

    def execute(self, sql, params=()):
        self.statements.append((" ".join(sql.split()), tuple(params)))
        return self.conn.execute(sql, params)


class _AmbiguousCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _AmbiguousRowcountDB(_RacingDB):
    """Reports a broken/unknown rowcount for the CAS rehash write only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn, rotate=False)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        if normalized.startswith("UPDATE auth_users SET password_hash"):
            self.statements.append((normalized, tuple(params)))
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


class _Crypto:
    dummy = "hash_dummy"

    @staticmethod
    def blind_index(value, context):
        return "idx"

    @staticmethod
    def verify_password(password, stored_hash):
        return password == _PASSWORD and stored_hash == _OLD_HASH

    @staticmethod
    def needs_rehash(stored_hash):
        return stored_hash in (_OLD_HASH, _ROTATED_HASH)

    @staticmethod
    def hash_password(password):
        return _NEW_HASH


class _Session:
    def __init__(self, token):
        self.token = token


class _Harness(LoginMixin):
    """Only the collaborators ``login`` actually touches on this path."""

    def __init__(self, db):
        self._db = db
        self._config = {}
        self.crypto = _Crypto()
        self._dummy_password_hash = _Crypto.dummy
        self.audits = []

    def _get_timestamp(self):
        return 1_700_000_000_000

    def _log_audit(self, *args, **kwargs):
        self.audits.append((args, kwargs))

    def _clear_failed_login_state(self, user_id):
        pass

    def _create_session(self, user_id, device_id, ip_address, user_agent):
        return _Session("session-token")

    def get_user(self, user_id):
        return None


def _login(db):
    # No IP/device: skips throttle tables and device/IP tracking.
    return _Harness(db).login("victim", _PASSWORD)


def _row(conn):
    return conn.execute(
        "SELECT password_hash FROM auth_users WHERE id = ?", (_USER_ID,)
    ).fetchone()[0]


def test_stale_rotation_is_not_clobbered():
    """A rotation between read and write must survive the login rehash."""
    conn = _connection()
    db = _RacingDB(conn, rotate=True)
    assert _login(db) is not None
    assert db.rotated, "the concurrent rotation must land in the race window"
    assert _row(conn) == _ROTATED_HASH, "the stale rehash must be denied"
    cas = [
        (sql, params)
        for sql, params in db.statements
        if "WHERE id = ? AND password_hash = ?" in sql
    ]
    assert len(cas) == 1
    assert _OLD_HASH in cas[0][1], "the CAS must re-state the verified hash"
    conn.close()


def test_rehash_applies_when_snapshot_is_current():
    """The CAS still matches (and upgrades) in the normal, unraced case."""
    conn = _connection()
    db = _RacingDB(conn, rotate=False)
    assert _login(db) is not None
    assert _row(conn) == _NEW_HASH
    conn.close()


@pytest.mark.parametrize("rowcount", [None, -1, 0, True, False])
def test_unknown_rowcount_denies_upgrade(rowcount):
    """Unknown/negative/bool rowcounts must never count as a won CAS."""
    conn = _connection()
    db = _AmbiguousRowcountDB(conn, rowcount)
    assert _login(db) is not None  # the password was correct at read time
    assert _row(conn) == _OLD_HASH, "no credential may be clobbered"
    conn.close()


def test_wrong_password_denies_upgrade():
    """A failed verification must never reach the credential write."""
    conn = _connection()
    db = _RacingDB(conn, rotate=False)
    with pytest.raises(InvalidCredentialsError):
        _Harness(db).login("victim", "WrongPass123!")
    assert _row(conn) == _OLD_HASH
    assert not [
        sql
        for sql, _ in db.statements
        if sql.startswith("UPDATE auth_users SET password_hash")
    ], "a failed verification must never write the credential"
    conn.close()
