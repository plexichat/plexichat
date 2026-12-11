"""Admin OTP begin-setup must not install a secret over a rotated snapshot.

``OTPSetupMixin.begin_otp_setup`` re-verified the admin password, then
installed a freshly minted TOTP secret with an unconditional
``UPDATE ... WHERE id = ?`` (also clearing OTP state to
``totp_enabled=0, must_setup_otp=1``). A sibling worker that rotated the
password -- the compromise response to a stolen session -- confirmed setup,
installed a different pending secret, or changed the legacy plaintext
secret between the verify read and the write was silently overwritten: the
account ended up on this stale caller's just-minted second factor. The
install now re-asserts the verified snapshot (password hash, both secret
columns and the enabled/must-setup state) and fails closed, disclosing no
secret and minting no challenge, on zero or unreportable rowcount.

The concurrent rotation is injected deterministically inside the stubbed
password-verify step (the verified snapshot is returned, then the sibling
change lands before the UPDATE) -- no sleeps or wall-clock timing.
"""

import sqlite3

import pytest

from src.core.admin.auth import otp_setup_mixin as osm

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 173_003
_OLD_HASH = "hash_old"
_ROTATED_HASH = "hash_rotated"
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
        "id INTEGER PRIMARY KEY, username TEXT, email TEXT, password_hash TEXT, "
        "created_at INTEGER, last_login INTEGER, totp_enabled INTEGER, "
        "must_setup_otp INTEGER, backup_codes TEXT, totp_secret TEXT, "
        "totp_secret_encrypted TEXT, backup_codes_hash TEXT, "
        "otp_last_used_code TEXT, otp_last_used_at INTEGER)"
    )
    # Pending first setup: not yet enabled, setup still required.
    conn.execute(
        "INSERT INTO admin_users VALUES "
        f"({_ADMIN_ID}, 'admin', 'a@example.com', ?, 1, 2, 0, 1, ?, NULL, ?, NULL, '123456', 99)",
        (_OLD_HASH, _OLD_CODES, _OLD_SECRET),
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
        "totp_enabled": 0,
        "must_setup_otp": 1,
        "backup_codes": _OLD_CODES,
        "totp_secret": None,
        "totp_secret_encrypted": _OLD_SECRET,
        "backup_codes_hash": None,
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
    """Reports a broken/unknown rowcount for the install write only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        if "otp_last_used_at = NULL" in sql:
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


class _Harness(osm.OTPSetupMixin):
    def __init__(self, db):
        self._db = db


def _row(conn):
    return dict(
        conn.execute(
            "SELECT password_hash, totp_enabled, must_setup_otp, backup_codes, "
            "totp_secret, totp_secret_encrypted, backup_codes_hash, "
            "otp_last_used_code, otp_last_used_at FROM admin_users WHERE id = ?",
            (_ADMIN_ID,),
        ).fetchone()
    )


def _install(monkeypatch, db, rotate, conn=None):
    """Run begin_otp_setup with verify stubbed; apply sibling rotation mid-call."""
    challenges = []

    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)

    def _verify(_db, _admin_id, _password):
        snapshot = _snapshot()
        if rotate is not None and conn is not None:
            # Sibling-worker change lands AFTER this call's snapshot read and
            # BEFORE its UPDATE; the stale snapshot is still handed back,
            # exactly like a real raced SELECT would.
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
        return True, snapshot, ""

    monkeypatch.setattr(osm, "_verify_admin_password", _verify)
    monkeypatch.setattr(osm.pyotp, "random_base32", lambda: "NEWSECRET")

    class _FakeTOTP:
        def __init__(self, secret):
            self.secret = secret

        def provisioning_uri(self, name, issuer_name):
            return "otpauth://x"

    monkeypatch.setattr(osm.pyotp, "TOTP", _FakeTOTP)
    monkeypatch.setattr(
        "src.utils.encryption.encrypt_data",
        lambda value, context=None: _NEW_SECRET,
    )
    monkeypatch.setattr(
        osm,
        "_create_otp_challenge",
        lambda *a, **k: challenges.append(a) or "challenge-new",
    )
    result = _Harness(db).begin_otp_setup(_ADMIN_ID, "pw")
    return result, challenges


@pytest.mark.parametrize("rotate", ["password", "enable", "secret", "plaintext"])
def test_begin_otp_setup_denies_when_snapshot_rotates_mid_call(monkeypatch, rotate):
    conn = _connection()
    result, challenges = _install(monkeypatch, _RealDB(conn), rotate, conn=conn)

    assert result.success is False
    assert result.otp_secret is None
    assert result.challenge_token is None
    assert challenges == []
    row = _row(conn)
    # The rotated account state survives untouched: the stale setup must not
    # have installed its secret (or reset OTP state) over it.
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
def test_begin_otp_setup_denies_on_unreportable_rowcount(monkeypatch, rowcount):
    conn = _connection()
    before = _row(conn)
    result, challenges = _install(
        monkeypatch, _AmbiguousRowcountDB(conn, rowcount), rotate=None
    )

    assert result.success is False
    assert result.otp_secret is None
    assert result.challenge_token is None
    assert challenges == []
    assert _row(conn) == before


def test_begin_otp_setup_installs_secret_and_resets_state_when_snapshot_current(
    monkeypatch,
):
    conn = _connection()
    result, challenges = _install(monkeypatch, _RealDB(conn), rotate=None)

    assert result.success is True
    assert result.requires_otp_setup is True
    assert result.otp_secret == "NEWSECRET"
    assert result.challenge_token == "challenge-new"
    assert challenges
    row = _row(conn)
    assert row["password_hash"] == _OLD_HASH
    assert row["totp_enabled"] == 0  # pending until verify_otp_setup confirms
    assert row["must_setup_otp"] == 1
    assert row["totp_secret"] is None
    assert row["totp_secret_encrypted"] == _NEW_SECRET
    assert row["backup_codes"] is None
    assert row["backup_codes_hash"] is None
    assert row["otp_last_used_code"] is None
    assert row["otp_last_used_at"] is None
