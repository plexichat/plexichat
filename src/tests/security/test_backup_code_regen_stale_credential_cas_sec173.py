"""Backup-code regeneration must not authorize a stale credential snapshot.

``TwoFactorMixin.regenerate_backup_codes`` selected ``password_hash`` and
``totp_enabled``, verified the password against that snapshot and then wrote
the freshly hashed backup codes with an unconditional ``UPDATE ... WHERE id``.
A sibling worker that rotated the password (or disabled 2FA) between the read
and the write used to be ignored: a caller holding the OLD password could keep
minting valid backup codes on the account's CURRENT credentials. The write now
re-asserts the exact verified ``password_hash`` and ``totp_enabled`` in its
WHERE and denies when the CAS matches no row (or the driver cannot report a
row count). It also re-asserts ``totp_secret_encrypted`` (mirroring the admin
regeneration CAS and user ``disable_2fa``): a sibling that disables and
re-confirms a NEW TOTP secret between the read and the write ends
``totp_enabled = 1`` with the password unchanged, so without the secret
predicate the stale caller's fresh codes would be installed over -- and
disclosed to -- the rotated second factor. A missing/NULL snapshot secret
fails closed the same way.

The tests use an in-memory SQLite database and inject the concurrent rotation
deterministically between the read and the write -- no sleeps or wall-clock
timing.
"""

import sqlite3
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import AuthError
from src.core.auth.managers import twofactor as twofactor_module
from src.core.auth.managers.twofactor import TwoFactorMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_USER_ID = 173_001
_OLD_HASH = "hash_old"
_ROTATED_HASH = "hash_rotated"
_OLD_SECRET = "enc_old_secret"
_ROTATED_SECRET = "enc_rotated_secret"
_ROTATED_CODES = '["rotated-code-hash"]'
_OLD_CODES = '["old-code-hash"]'
_NEW_CODES_JSON = '["hashed-A", "hashed-B"]'


def _connection(secret=_OLD_SECRET):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, password_hash TEXT, totp_enabled INTEGER, "
        "backup_codes_hash TEXT, totp_secret_encrypted TEXT)"
    )
    conn.execute(
        "INSERT INTO auth_users VALUES (?, ?, 1, ?, ?)",
        (_USER_ID, _OLD_HASH, _OLD_CODES, secret),
    )
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling-worker credential rotation."""

    def __init__(self, conn, rotate):
        self.conn = conn
        self.rotate = rotate  # None | "password" | "totp" | "secret"
        self.rotated = False
        self.statements = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and isinstance(sql, str)
            and "password_hash, totp_enabled" in sql
        ):
            # The concurrent change lands AFTER regenerate_backup_codes'
            # verification snapshot and BEFORE its UPDATE. We still hand back
            # the stale row, exactly like a real raced SELECT would.
            self.rotated = True
            if self.rotate == "password":
                self.conn.execute(
                    "UPDATE auth_users SET password_hash = ? WHERE id = ?",
                    (_ROTATED_HASH, params[0]),
                )
            elif self.rotate == "secret":
                # Sibling disables and re-confirms a NEW TOTP secret: enabled
                # stays 1 and the password is unchanged, only the secret
                # (and its recovery codes) moved.
                self.conn.execute(
                    "UPDATE auth_users SET totp_secret_encrypted = ?, "
                    "backup_codes_hash = ? WHERE id = ?",
                    (_ROTATED_SECRET, _ROTATED_CODES, params[0]),
                )
            else:
                self.conn.execute(
                    "UPDATE auth_users SET totp_enabled = 0 WHERE id = ?",
                    (params[0],),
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
    """Reports a broken/unknown rowcount for the CAS write only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn, rotate=False)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        if normalized.startswith("UPDATE auth_users SET backup_codes_hash"):
            self.statements.append((normalized, tuple(params)))
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


class _Crypto:
    @staticmethod
    def verify_password(password, stored_hash):
        return password == "OldPass123!" and stored_hash == _OLD_HASH


class _Harness(TwoFactorMixin):
    """Only the collaborators regenerate_backup_codes actually touches."""

    def __init__(self, db):
        self._db = db
        self._config = {}
        self.crypto = _Crypto()


def _regenerate(db):
    harness = _Harness(db)
    with (
        patch.object(
            twofactor_module.totp_module,
            "generate_backup_codes",
            return_value=["AAAA", "BBBB"],
        ),
        patch.object(
            twofactor_module.totp_module,
            "hash_backup_codes",
            return_value=["hashed-A", "hashed-B"],
        ),
    ):
        return harness.regenerate_backup_codes(_USER_ID, "OldPass123!")


def _row(conn):
    return conn.execute(
        "SELECT password_hash, totp_enabled, backup_codes_hash, "
        "totp_secret_encrypted FROM auth_users WHERE id = ?",
        (_USER_ID,),
    ).fetchone()


def test_stale_password_snapshot_denies_regeneration():
    """A password rotation between read and write must not be overwritten."""
    conn = _connection()
    db = _RacingDB(conn, rotate="password")
    with pytest.raises(AuthError):
        _regenerate(db)
    assert db.rotated, "the concurrent rotation must land in the race window"
    row = _row(conn)
    assert row["password_hash"] == _ROTATED_HASH
    assert row["backup_codes_hash"] == _OLD_CODES, "stale mint must be denied"
    # Non-vacuous: the CAS really re-stated the verified hash as a parameter.
    cas = [
        (sql, params)
        for sql, params in db.statements
        if "password_hash = ?" in sql and "backup_codes_hash" in sql
    ]
    assert len(cas) == 1
    assert _OLD_HASH in cas[0][1]
    conn.close()


def test_stale_secret_snapshot_denies_regeneration():
    """A TOTP-secret rotation between read and write must deny the mint.

    The sibling re-confirm leaves ``totp_enabled = 1`` and the password
    unchanged, so only the ``totp_secret_encrypted`` predicate can stop the
    stale caller installing (and receiving) fresh codes over the new
    second factor.
    """
    conn = _connection()
    db = _RacingDB(conn, rotate="secret")
    with pytest.raises(AuthError):
        _regenerate(db)
    assert db.rotated, "the concurrent rotation must land in the race window"
    row = _row(conn)
    assert row["password_hash"] == _OLD_HASH
    assert row["totp_enabled"] == 1
    assert row["totp_secret_encrypted"] == _ROTATED_SECRET
    assert row["backup_codes_hash"] == _ROTATED_CODES, "stale mint must be denied"
    # Non-vacuous: the CAS really re-stated the verified secret as a parameter.
    cas = [
        (sql, params)
        for sql, params in db.statements
        if "totp_secret_encrypted = ?" in sql and "backup_codes_hash" in sql
    ]
    assert len(cas) == 1
    assert _OLD_SECRET in cas[0][1]
    assert cas[0][1][-1] == _OLD_HASH, "password predicate stays last"
    conn.close()


def test_missing_secret_snapshot_denies_regeneration():
    """An enabled row with no secret snapshot must fail closed (deny)."""
    conn = _connection(secret=None)
    db = _RacingDB(conn, rotate=None)
    with pytest.raises(AuthError):
        _regenerate(db)
    row = _row(conn)
    assert row["totp_secret_encrypted"] is None
    assert row["backup_codes_hash"] == _OLD_CODES
    conn.close()


def test_stale_totp_state_denies_regeneration():
    """A 2FA disable between read and write must deny the mint."""
    conn = _connection()
    db = _RacingDB(conn, rotate="totp")
    with pytest.raises(AuthError):
        _regenerate(db)
    assert db.rotated
    assert _row(conn)["totp_enabled"] == 0
    assert _row(conn)["backup_codes_hash"] == _OLD_CODES
    conn.close()


def test_regeneration_succeeds_when_credential_unchanged():
    """The CAS still matches (and rotates codes) in the normal case."""
    conn = _connection()
    db = _RacingDB(conn, rotate=None)
    assert _regenerate(db) == ["AAAA", "BBBB"]
    row = _row(conn)
    assert row["backup_codes_hash"] == _NEW_CODES_JSON
    assert row["totp_secret_encrypted"] == _OLD_SECRET
    conn.close()


@pytest.mark.parametrize("rowcount", [None, -1, 0, True, False])
def test_unknown_rowcount_denies_regeneration(rowcount):
    """Unknown/negative/bool rowcounts must never count as a won CAS."""
    conn = _connection()
    db = _AmbiguousRowcountDB(conn, rowcount)
    with pytest.raises(AuthError):
        _regenerate(db)
    assert _row(conn)["backup_codes_hash"] == _OLD_CODES
    conn.close()
