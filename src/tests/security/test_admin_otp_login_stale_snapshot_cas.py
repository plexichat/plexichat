"""Admin login-path OTP install must not overwrite a rotated snapshot.

``AuthenticationMixin.authenticate_admin`` password-verifies a snapshot row,
then on the must-setup / not-enabled branch installed a freshly minted TOTP
secret with an unconditional ``UPDATE ... WHERE id = ?``. A sibling worker
that rotated the password -- the compromise response to a stolen session --
confirmed setup, disabled OTP, or installed a different pending secret
between the verify read and the write was silently overwritten: the account
ended up on the stale caller's just-minted second factor. The install now
re-asserts the verified snapshot (password hash, both secret columns and
the enabled/must-setup state, mirroring ``begin_otp_setup``) and fails
closed, disclosing no secret and minting no challenge, on zero or
unreportable rowcount.

The concurrent rotation is injected deterministically inside the stubbed
password-verify step (the snapshot is already read, then the sibling change
lands before the UPDATE) -- no sleeps or wall-clock timing.
"""

import sqlite3

import pytest

import src.core.admin.auth.auth_mixin as mixin
import src.core.database as database
import src.utils.encryption as encryption
from src.core.admin.auth.auth_mixin import AuthenticationMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_004
_OLD_HASH = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"
_ROTATED_HASH = "$argon2id$v=19$m=65536,t=3,p=2$cm90YXRlZA$aGFzaA"
_OLD_SECRET = "enc_pending_old"
_OTHER_SECRET = "enc_other_secret"
_OTHER_PLAINTEXT = "OTHERPLAINTEXT"
_OLD_CODES = "AAA111,BBB222"
_OTHER_CODES_JSON = '["other-code-hash"]'
_NEW_SECRET = "enc_new_secret"


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE admin_users ("
        "id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, "
        "totp_secret TEXT, totp_secret_encrypted TEXT, totp_enabled INTEGER, "
        "must_setup_otp INTEGER, backup_codes TEXT, backup_codes_hash TEXT, "
        "last_login INTEGER)"
    )
    # Pending first setup: not yet enabled, setup still required.
    conn.execute(
        "INSERT INTO admin_users VALUES "
        f"({_ADMIN_ID}, 'admin', ?, NULL, ?, 0, 1, ?, NULL, NULL)",
        (_OLD_HASH, _OLD_SECRET, _OLD_CODES),
    )
    conn.commit()
    return conn


def _snapshot_dict():
    return {
        "id": _ADMIN_ID,
        "password_hash": _OLD_HASH,
        "totp_secret": None,
        "totp_secret_encrypted": _OLD_SECRET,
        "totp_enabled": 0,
        "must_setup_otp": 1,
    }


def _rotate(conn, rotate):
    if rotate == "password":
        conn.execute(
            "UPDATE admin_users SET password_hash = ? WHERE id = ?",
            (_ROTATED_HASH, _ADMIN_ID),
        )
    elif rotate == "enable":
        # Sibling confirmed the pending setup (verify_otp_setup):
        # flips enabled/must-setup and installs its backup codes.
        conn.execute(
            "UPDATE admin_users SET totp_enabled = 1, must_setup_otp = 0, "
            "backup_codes = NULL, backup_codes_hash = ? WHERE id = ?",
            (_OTHER_CODES_JSON, _ADMIN_ID),
        )
    elif rotate == "plaintext":
        conn.execute(
            "UPDATE admin_users SET totp_secret = ? WHERE id = ?",
            (_OTHER_PLAINTEXT, _ADMIN_ID),
        )
    else:  # "secret": sibling setup installed another pending secret
        conn.execute(
            "UPDATE admin_users SET totp_secret_encrypted = ? WHERE id = ?",
            (_OTHER_SECRET, _ADMIN_ID),
        )
    conn.commit()


class _RealDB:
    """Real sqlite handle passed straight through to the mixin."""

    def __init__(self, conn, as_dict=False):
        self.conn = conn
        self.as_dict = as_dict

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, tuple(params)).fetchone()
        if row is None:
            return None
        return dict(row) if self.as_dict else row

    def execute(self, sql, params=()):
        return self.conn.execute(sql, tuple(params))


class _AmbiguousCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _AmbiguousRowcountDB(_RealDB):
    """Reports a broken/unknown rowcount for the install write only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        if "totp_secret_encrypted = ?" in sql and "must_setup_otp = 1" in sql:
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


class _Manager(AuthenticationMixin):
    def __init__(self, db):
        self._db = db


def _row(conn):
    return dict(
        conn.execute(
            "SELECT password_hash, totp_enabled, must_setup_otp, backup_codes, "
            "totp_secret, totp_secret_encrypted, backup_codes_hash "
            "FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _login(monkeypatch, db, rotate, conn=None):
    """Run authenticate_admin; apply sibling rotation mid-call if requested."""
    challenges = []

    monkeypatch.setattr(
        mixin.config,
        "get",
        lambda key, default=None: (
            {"require_otp": True, "rate_limit": {}}
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(mixin, "_check_rate_limit", lambda *a, **k: (True, 0))
    monkeypatch.setattr(mixin, "_check_admin_password_budget", lambda *a, **k: True)
    monkeypatch.setattr(database, "reset_rate_limit", lambda *a, **k: None)

    def _verify(_password, _hash):
        # Snapshot already read by fetch_one; sibling change lands now,
        # before the install UPDATE, exactly like a real raced write.
        if rotate is not None and conn is not None:
            _rotate(conn, rotate)
        return True

    monkeypatch.setattr(encryption, "verify_password", _verify)
    monkeypatch.setattr(
        encryption,
        "encrypt_data",
        lambda value, context=None: _NEW_SECRET,
    )
    monkeypatch.setattr(
        mixin,
        "_create_otp_challenge",
        lambda *a, **k: challenges.append(a) or "challenge-new",
    )
    result = _Manager(db).authenticate_admin("admin", "the-right-password", "127.0.0.1")
    return result, challenges


@pytest.mark.parametrize("rotate", ["password", "enable", "secret", "plaintext"])
@pytest.mark.parametrize("as_dict", [False, True])
def test_login_otp_install_denies_when_snapshot_rotates_mid_call(
    monkeypatch, rotate, as_dict
):
    conn = _connection()
    db = _RealDB(conn, as_dict=as_dict)
    result, challenges = _login(monkeypatch, db, rotate, conn=conn)

    assert result.success is False
    assert result.otp_secret is None
    assert result.otp_qr_uri is None
    assert result.challenge_token is None
    assert result.requires_otp_setup is False
    assert challenges == []
    row = _row(conn)
    # The rotated account state survives untouched: the stale login must not
    # have installed its secret over it.
    if rotate == "password":
        assert row["password_hash"] == _ROTATED_HASH
        assert row["totp_enabled"] == 0
        assert row["must_setup_otp"] == 1
        assert row["totp_secret_encrypted"] == _OLD_SECRET
        assert row["backup_codes"] == _OLD_CODES
    elif rotate == "enable":
        assert row["totp_enabled"] == 1
        assert row["must_setup_otp"] == 0
        assert row["backup_codes_hash"] == _OTHER_CODES_JSON
        assert row["totp_secret_encrypted"] == _OLD_SECRET
    elif rotate == "plaintext":
        assert row["totp_secret"] == _OTHER_PLAINTEXT
        assert row["totp_secret_encrypted"] == _OLD_SECRET
        assert row["backup_codes"] == _OLD_CODES
    else:
        assert row["totp_secret_encrypted"] == _OTHER_SECRET
        assert row["totp_enabled"] == 0
        assert row["must_setup_otp"] == 1
        assert row["backup_codes"] == _OLD_CODES


@pytest.mark.parametrize("rowcount", [None, -1, 0])
def test_login_otp_install_denies_on_unreportable_rowcount(monkeypatch, rowcount):
    conn = _connection()
    before = _row(conn)
    result, challenges = _login(
        monkeypatch, _AmbiguousRowcountDB(conn, rowcount), rotate=None
    )

    assert result.success is False
    assert result.otp_secret is None
    assert result.challenge_token is None
    assert challenges == []
    assert _row(conn) == before


@pytest.mark.parametrize("as_dict", [False, True])
def test_login_otp_install_succeeds_when_snapshot_current(monkeypatch, as_dict):
    conn = _connection()
    result, challenges = _login(
        monkeypatch, _RealDB(conn, as_dict=as_dict), rotate=None
    )

    assert result.success is True
    assert result.requires_otp_setup is True
    assert result.otp_secret  # disclosed only after the CAS consumed
    assert result.challenge_token == "challenge-new"
    assert challenges
    row = _row(conn)
    assert row["password_hash"] == _OLD_HASH
    assert row["must_setup_otp"] == 1
    assert row["totp_secret"] is None
    assert row["totp_secret_encrypted"] == _NEW_SECRET
    # Login-path install semantics preserved: backup codes untouched.
    assert row["backup_codes"] == _OLD_CODES
