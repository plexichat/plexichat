"""2FA setup must not install a pending secret/backup codes over a rotated account.

``TwoFactorMixin.setup_2fa`` read ``totp_enabled`` and then wrote a brand-new
TOTP secret plus freshly minted backup-code digests with an unconditional
``UPDATE ... WHERE id = ?``. A sibling worker that confirmed 2FA (flipping
``totp_enabled`` to 1 on a different secret), rotated the password, or
installed a different pending secret between that read and the write was
silently overwritten: the account ended up enabled on the stale caller's
just-minted secret and backup codes, handing the new second factor to
whoever held the old snapshot. The write now re-asserts the exact snapshot
(``totp_enabled``, ``password_hash`` and the pending secret) and denies when
the compare-and-set matches no row (or the driver cannot report a row
count), disclosing no secret or backup codes.

The concurrent rotation is injected deterministically between the snapshot
read and the write -- no sleeps or wall-clock timing.
"""

import json
import sqlite3
from unittest.mock import patch

import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import AuthError
from src.core.auth.managers.twofactor import TwoFactorMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_USER_ID = 173_002
_OLD_HASH = "hash_old"
_ROTATED_HASH = "hash_rotated"
_OLD_SECRET = "enc_pending_old"
_OTHER_SECRET = "enc_other_secret"
_OLD_CODES_JSON = '["old-code-hash"]'
_OTHER_CODES_JSON = '["other-code-hash"]'
_NEW_SECRET = "enc_new_secret"
_NEW_CODES = ["AAAA-BBBB", "CCCC-DDDD"]


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, "
        "totp_enabled INTEGER, totp_secret_encrypted TEXT, "
        "backup_codes_hash TEXT)"
    )
    conn.execute(
        "INSERT INTO auth_users VALUES (?, ?, ?, 0, ?, ?)",
        (_USER_ID, "victim", _OLD_HASH, _OLD_SECRET, _OLD_CODES_JSON),
    )
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling-worker credential change."""

    def __init__(self, conn, rotate):
        self.conn = conn
        self.rotate = rotate  # None | "enable" | "password" | "secret"
        self.rotated = False
        self.statements = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and isinstance(sql, str)
            and "totp_secret_encrypted" in sql
        ):
            # The concurrent change lands AFTER setup_2fa's snapshot read and
            # BEFORE its UPDATE; the stale row is still handed back, exactly
            # like a real raced SELECT would.
            self.rotated = True
            if self.rotate == "enable":
                self.conn.execute(
                    "UPDATE auth_users SET totp_enabled = 1, "
                    "totp_secret_encrypted = ?, backup_codes_hash = ? WHERE id = ?",
                    (_OTHER_SECRET, _OTHER_CODES_JSON, params[0]),
                )
            elif self.rotate == "password":
                self.conn.execute(
                    "UPDATE auth_users SET password_hash = ? WHERE id = ?",
                    (_ROTATED_HASH, params[0]),
                )
            else:  # "secret": a sibling setup installed another pending secret
                self.conn.execute(
                    "UPDATE auth_users SET totp_secret_encrypted = ? WHERE id = ?",
                    (_OTHER_SECRET, params[0]),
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
        super().__init__(conn, rotate=None)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        if normalized.startswith("UPDATE auth_users SET totp_secret_encrypted"):
            self.statements.append((normalized, tuple(params)))
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


class _Harness(TwoFactorMixin):
    """Only the collaborators setup_2fa actually touches."""

    def __init__(self, db):
        self._db = db


def _patches():
    return [
        patch.object(totp_module, "generate_totp_secret", return_value="NEWSECRET"),
        patch.object(totp_module, "generate_backup_codes", return_value=list(_NEW_CODES)),
        patch.object(
            totp_module, "encrypt_totp_secret", return_value=_NEW_SECRET
        ),
        patch.object(totp_module, "generate_totp_uri", return_value="otpauth://x"),
    ]


def _row(conn):
    return dict(
        conn.execute(
            "SELECT password_hash, totp_enabled, totp_secret_encrypted, "
            "backup_codes_hash FROM auth_users WHERE id = ?",
            (_USER_ID,),
        ).fetchone()
    )


@pytest.mark.parametrize("rotate", ["enable", "password", "secret"])
def test_setup_2fa_denies_when_snapshot_rotates_mid_call(rotate):
    conn = _connection()
    harness = _Harness(_RacingDB(conn, rotate))

    patches = _patches()
    for p in patches:
        p.start()
    try:
        with pytest.raises(AuthError):
            harness.setup_2fa(_USER_ID)
    finally:
        for p in patches:
            p.stop()

    row = _row(conn)
    # The rotated account state survives untouched: the stale setup must not
    # have installed its secret or backup-code digests over it.
    if rotate == "enable":
        assert row["totp_enabled"] == 1
        assert row["totp_secret_encrypted"] == _OTHER_SECRET
        assert row["backup_codes_hash"] == _OTHER_CODES_JSON
    elif rotate == "password":
        assert row["password_hash"] == _ROTATED_HASH
        assert row["totp_enabled"] == 0
        assert row["totp_secret_encrypted"] == _OLD_SECRET
        assert row["backup_codes_hash"] == _OLD_CODES_JSON
    else:
        assert row["totp_secret_encrypted"] == _OTHER_SECRET
        assert row["backup_codes_hash"] == _OLD_CODES_JSON


@pytest.mark.parametrize("rowcount", [None, -1, 0])
def test_setup_2fa_denies_on_unreportable_rowcount(rowcount):
    conn = _connection()
    harness = _Harness(_AmbiguousRowcountDB(conn, rowcount))

    patches = _patches()
    for p in patches:
        p.start()
    try:
        with pytest.raises(AuthError):
            harness.setup_2fa(_USER_ID)
    finally:
        for p in patches:
            p.stop()


def test_setup_2fa_installs_pending_secret_and_backup_codes_when_snapshot_current():
    conn = _connection()
    harness = _Harness(_RacingDB(conn, rotate=None))

    patches = _patches()
    for p in patches:
        p.start()
    try:
        result = harness.setup_2fa(_USER_ID)
    finally:
        for p in patches:
            p.stop()

    assert result.secret == "NEWSECRET"
    assert result.backup_codes == _NEW_CODES
    row = _row(conn)
    assert row["totp_enabled"] == 0  # still pending until confirm_2fa
    assert row["totp_secret_encrypted"] == _NEW_SECRET
    assert json.loads(row["backup_codes_hash"]) == totp_module.hash_backup_codes(
        _NEW_CODES
    )
