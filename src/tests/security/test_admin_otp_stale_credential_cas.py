"""Admin OTP state transitions must be bound to the verified credential snapshot.

Every admin OTP mutation reads (and verifies) ``admin_users`` first and writes
afterwards:

* ``verify_otp_setup`` enables OTP and replaces the recovery codes,
* ``verify_otp`` mints an admin session,
* ``disable_otp`` clears OTP,
* ``regenerate_backup_codes`` rewrites the recovery codes.

The writes were unconditional ``WHERE id = ?`` statements (or a CAS on the
presented code only), so a sibling worker rotating the TOTP secret or the admin
password between the verification read and the write applied the already
authorized decision to the NEW credential.  The user-facing flows closed this
same stale-snapshot class in SEC-128 (``disable_2fa``), SEC-173
(``regenerate_backup_codes``) and SEC-208 (``confirm_2fa``); the admin mirrors
were never guarded.

Each test below rotates the row *after* the verification read (a sibling
worker committing in the check/use gap) and proves the guarded write refuses.
The doubles only enforce a predicate when the production SQL actually carries
it, so every test fails on the unguarded tree and passes only with the guard.
"""

import datetime
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pyotp
import pytest

from src.core.admin.auth import otp_mixin as om
from src.core.admin.auth import otp_setup_mixin as osm
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 700_001
FROZEN_INSTANT = datetime.datetime(2026, 1, 1, 12, 0, 0)


def _frozen_timestamp() -> int:
    return int(FROZEN_INSTANT.replace(tzinfo=datetime.timezone.utc).timestamp())


def _adjacent_codes(secret):
    """Two distinct codes that pyotp accepts at the frozen instant."""
    totp = pyotp.TOTP(secret)
    ts = _frozen_timestamp()
    current = totp.at(ts)
    adjacent = totp.at(ts + 30)
    assert current != adjacent
    with frozen_totp_time(FROZEN_INSTANT):
        assert totp.verify(current, valid_window=1) is True
        assert totp.verify(adjacent, valid_window=1) is True
    return current, adjacent


class _SnapshotDB:
    """``admin_users`` double that applies a pending rotation before a write.

    A rotation is only applied to the statements it can invalidate, and the
    predicates are enforced only when the statement carries them -- an
    unguarded statement is exactly the bug this suite is about.
    """

    def __init__(self, secret, *, password_hash="argon-old", totp_enabled=1):
        self.secret = secret
        self.row = {
            "totp_secret": None,
            "totp_secret_encrypted": "cipher-s1",
            "backup_codes": None,
            "backup_codes_hash": None,
            "otp_last_used_code": None,
            "otp_last_used_at": None,
            "password_hash": password_hash,
            "totp_enabled": totp_enabled,
        }
        self.pending_secret_rotation = None
        self.pending_password_rotation = None
        self.guarded_writes = []

    def fetch_one(self, sql, params=None):
        return dict(self.row)

    def _rotate_if_pending(self, sql):
        if self.pending_secret_rotation is not None and (
            "otp_last_used_code = ?" in sql or "totp_enabled = 1" in sql
        ):
            self.row["totp_secret_encrypted"] = self.pending_secret_rotation
            self.pending_secret_rotation = None
        if self.pending_password_rotation is not None and "password_hash" in sql:
            self.row["password_hash"] = self.pending_password_rotation
            self.pending_password_rotation = None

    def _claim_otp_code(self, sql, params):
        """Enforce the real code + window + secret single-use CAS when present."""
        self.guarded_writes.append((sql, params))
        code = params[0]
        now_ms = params[1]
        previous = self.row["otp_last_used_code"]
        last_at = self.row["otp_last_used_at"]
        window_ok = True
        if "otp_last_used_at IS NULL OR otp_last_used_at <=" in sql:
            floor = params[-2]
            window_ok = last_at is None or last_at <= floor
        secret_ok = True
        if "COALESCE(totp_secret_encrypted" in sql:
            secret_ok = (self.row["totp_secret_encrypted"] or "") == params[-1]
        if (previous is None or previous != code) and window_ok and secret_ok:
            self.row["otp_last_used_code"] = code
            self.row["otp_last_used_at"] = now_ms
            return SimpleNamespace(rowcount=1)
        return SimpleNamespace(rowcount=0)

    def execute(self, sql, params=None):
        params = tuple(params or ())
        self._rotate_if_pending(sql)

        if "otp_last_used_code = ?" in sql:
            return self._claim_otp_code(sql, params)

        if "SET totp_enabled = 1" in sql:
            self.guarded_writes.append((sql, params))
            secret_ok = True
            if "totp_secret_encrypted" in sql:
                secret_ok = (self.row["totp_secret_encrypted"] or "") == params[-1]
            if not secret_ok:
                return SimpleNamespace(rowcount=0)
            self.row["totp_enabled"] = 1
            return SimpleNamespace(rowcount=1)

        if "totp_enabled = 0" in sql:
            self.guarded_writes.append((sql, params))
            ok = True
            if "totp_enabled = 1" in sql:
                ok = ok and bool(self.row["totp_enabled"])
            if "COALESCE(totp_secret_encrypted, '') = ?" in sql:
                ok = ok and (self.row["totp_secret_encrypted"] or "") == params[-2]
            if "password_hash" in sql:
                ok = ok and self.row["password_hash"] == params[-1]
            if not ok:
                return SimpleNamespace(rowcount=0)
            self.row["totp_enabled"] = 0
            return SimpleNamespace(rowcount=1)

        if "SET backup_codes = NULL, backup_codes_hash = ?" in sql:
            self.guarded_writes.append((sql, params))
            ok = True
            if "totp_enabled = 1" in sql:
                ok = ok and bool(self.row["totp_enabled"])
            if "password_hash" in sql:
                ok = ok and self.row["password_hash"] == params[-1]
            return SimpleNamespace(rowcount=1 if ok else 0)

        return SimpleNamespace(rowcount=1)


@pytest.fixture
def decrypt_admin_secret(monkeypatch):
    """Make the stored ciphertext stand in for a real TOTP secret."""
    holder = {}

    def fake_decrypt(value, context=None):
        if value == holder.get("cipher"):
            return holder["secret"]
        raise ValueError("bad ciphertext")

    monkeypatch.setattr("src.utils.encryption.decrypt_data", fake_decrypt)
    return holder


def _otp_mixin(monkeypatch, db):
    monkeypatch.setattr(om, "_validate_otp_challenge", lambda *a, **k: True)
    monkeypatch.setattr(om, "_consume_otp_challenge", lambda *a, **k: None)
    monkeypatch.setattr(om, "_check_otp_attempt_limit", lambda *a, **k: True)
    monkeypatch.setattr(om, "_check_admin_otp_budget", lambda *a, **k: True)
    obj = object.__new__(om.OTPMixin)
    obj._db = db
    obj.create_session = MagicMock(return_value="session-token")
    obj.check_password_change_required = MagicMock(return_value=False)
    return obj


def test_setup_enable_refuses_after_concurrent_secret_rotation(
    monkeypatch, decrypt_admin_secret
):
    secret = pyotp.random_base32()
    decrypt_admin_secret.update(cipher="cipher-s1", secret=secret)
    db = _SnapshotDB(secret, totp_enabled=0)
    db.pending_secret_rotation = "cipher-s2"
    mixin = _otp_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        result = mixin.verify_otp_setup(ADMIN_ID, pyotp.TOTP(secret).now(), "challenge")

    assert result.success is False, (
        "a rotated secret must not be enabled by a stale code"
    )
    mixin.create_session.assert_not_called()
    assert db.row["totp_enabled"] == 0


def test_login_claim_refuses_after_concurrent_secret_rotation(
    monkeypatch, decrypt_admin_secret
):
    secret = pyotp.random_base32()
    decrypt_admin_secret.update(cipher="cipher-s1", secret=secret)
    db = _SnapshotDB(secret)
    db.pending_secret_rotation = "cipher-s2"
    mixin = _otp_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        result = mixin.verify_otp(ADMIN_ID, pyotp.TOTP(secret).now(), "challenge")

    assert result.success is False, "a session must not be minted for a rotated secret"
    mixin.create_session.assert_not_called()


def test_login_claim_refuses_adjacent_code_from_one_window(
    monkeypatch, decrypt_admin_secret
):
    """The whole accepted window is one credential, not one code string."""
    secret = pyotp.random_base32()
    decrypt_admin_secret.update(cipher="cipher-s1", secret=secret)
    db = _SnapshotDB(secret)
    mixin = _otp_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        current, adjacent = _adjacent_codes(secret)
        first = mixin.verify_otp(ADMIN_ID, current, "challenge-1")
        second = mixin.verify_otp(ADMIN_ID, adjacent, "challenge-2")

    assert first.success is True
    assert second.success is False, (
        "a second still-valid code from the same window must not mint another session"
    )
    assert mixin.create_session.call_count == 1


def test_disable_refuses_after_concurrent_password_rotation(monkeypatch):
    secret = pyotp.random_base32()
    db = _SnapshotDB(secret)
    # Legacy plaintext secret: this test is about the password snapshot and
    # avoids depending on the encryption layer.
    db.row["totp_secret"] = secret
    db.row["totp_secret_encrypted"] = None
    db.pending_password_rotation = "argon-new"
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda *a, **k: (True, dict(db.row), ""),
    )
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)
    monkeypatch.setattr(osm, "_check_admin_otp_budget", lambda *a, **k: True)
    monkeypatch.setattr(
        "src.core.admin.auth.helpers._check_otp_attempt_limit",
        lambda *a, **k: True,
    )
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = db

    with frozen_totp_time(FROZEN_INSTANT):
        ok, _message = mixin.disable_otp(
            ADMIN_ID, "current-password", pyotp.TOTP(secret).now()
        )

    assert ok is False, (
        "a password rotated after verification must not be disabled around"
    )
    assert db.row["totp_enabled"] == 1


def test_backup_code_regeneration_refuses_after_concurrent_password_rotation(
    monkeypatch,
):
    secret = pyotp.random_base32()
    db = _SnapshotDB(secret)
    db.pending_password_rotation = "argon-new"
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda *a, **k: (
            True,
            {
                "totp_enabled": 1,
                "password_hash": "argon-old",
                "totp_secret": secret,
                "totp_secret_encrypted": None,
            },
            "",
        ),
    )
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = db

    ok, codes, _message = mixin.regenerate_backup_codes(ADMIN_ID, "current-password")

    assert ok is False, "recovery codes must not be minted from a stale password check"
    assert codes == []
    assert json.loads(db.row.get("backup_codes_hash") or "[]") == []
