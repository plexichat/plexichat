"""Regression: authenticated admin-OTP replay revokes the admin session family.

``verify_otp``/``verify_otp_setup`` mint a fresh admin bearer session on a
successful code redemption. With ``valid_window=1`` the consumed TOTP code is
still a live authentication secret for the rest of its window, so presenting it
again means the credential leaked. The reuse guard used to detect that replay
and only return an error: the admin session minted by the first redemption
stayed live, and the reuse check ran before the code was verified at all.

Mirror the accepted 2FA-challenge / OAuth replay family revocations: verify the
secret first, then revoke every live admin session on an authenticated replay.
A wrong secret must fail before any revocation (no guess-triggered admin-wide
logout).
"""

import hashlib
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pyotp
import pytest

from src.core.admin.auth import otp_mixin as om
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 7


class _ReplayDB:
    """DB double that enforces the real otp_last_used_code CAS and tracks sessions."""

    def __init__(self, secret: str):
        self.row = {
            "totp_secret": secret,
            "totp_secret_encrypted": None,
            "backup_codes": None,
            "backup_codes_hash": None,
            "otp_last_used_code": None,
            "otp_last_used_at": None,
        }
        self.sessions = []
        self.revocations = []

    def fetch_one(self, sql, params=None):
        # This double models an install with no linked auth_users row, so the
        # live-owner gate in create_session finds nothing to block on.
        if "auth_users" in sql:
            return None
        return dict(self.row)

    def execute(self, sql, params=None):
        if "otp_last_used_code = ?" in sql:
            presented = params[0]
            previous = self.row["otp_last_used_code"]
            if previous is None or previous != presented:
                self.row["otp_last_used_code"] = presented
                return SimpleNamespace(rowcount=1)
            return SimpleNamespace(rowcount=0)
        if sql.startswith("INSERT INTO admin_sessions"):
            self.sessions.append(tuple(params))
            return SimpleNamespace(rowcount=1)
        if sql.startswith("DELETE FROM admin_sessions"):
            self.revocations.append(tuple(params))
            self.sessions = [p for p in self.sessions if p[1] != params[0]]
            return SimpleNamespace(rowcount=1)
        return SimpleNamespace(rowcount=1)


@pytest.fixture
def mixin(monkeypatch):
    monkeypatch.setattr(om, "_validate_otp_challenge", lambda *a, **k: True)
    monkeypatch.setattr(om, "_consume_otp_challenge", lambda *a, **k: None)
    monkeypatch.setattr(om, "_check_otp_attempt_limit", lambda *a, **k: True)
    monkeypatch.setattr(om, "_check_admin_otp_budget", lambda *a, **k: True)
    obj = object.__new__(om.OTPMixin)
    obj.check_password_change_required = MagicMock(return_value=False)
    return obj


def _wrong_code(code: str) -> str:
    return "999999" if code == "000000" else "000000"


def test_authenticated_login_replay_revokes_admin_session_family(mixin):
    secret = pyotp.random_base32()
    with frozen_totp_time():
        code = pyotp.TOTP(secret).now()
    db = _ReplayDB(secret)
    mixin._db = db

    with frozen_totp_time():
        first = mixin.verify_otp(ADMIN_ID, code, "challenge-1")
    assert first.success is True
    assert len(db.sessions) == 1

    # Authenticated replay: correct (still-valid) secret, already consumed.
    with frozen_totp_time():
        replay = mixin.verify_otp(ADMIN_ID, code, "challenge-2")
    assert replay.success is False
    assert "already used" in (replay.error or "")

    # The admin session minted by the first redemption must not stay live.
    assert db.revocations == [(ADMIN_ID,)]
    assert db.sessions == []


def test_wrong_secret_replay_does_not_revoke(mixin):
    secret = pyotp.random_base32()
    with frozen_totp_time():
        code = pyotp.TOTP(secret).now()
    db = _ReplayDB(secret)
    mixin._db = db

    with frozen_totp_time():
        assert mixin.verify_otp(ADMIN_ID, code, "challenge-1").success is True
    assert len(db.sessions) == 1

    with frozen_totp_time():
        replay = mixin.verify_otp(ADMIN_ID, _wrong_code(code), "challenge-2")
    assert replay.success is False

    # A guessed/wrong secret must never trigger family-wide revocation.
    assert db.revocations == []
    assert len(db.sessions) == 1


def test_authenticated_setup_replay_revokes_admin_session_family(mixin):
    secret = pyotp.random_base32()
    with frozen_totp_time():
        code = pyotp.TOTP(secret).now()
    db = _ReplayDB(secret)
    mixin._db = db

    with frozen_totp_time():
        first = mixin.verify_otp_setup(ADMIN_ID, code, "challenge-1")
    assert first.success is True
    assert len(db.sessions) == 1

    with frozen_totp_time():
        replay = mixin.verify_otp_setup(ADMIN_ID, code, "challenge-2")
    assert replay.success is False
    assert "already used" in (replay.error or "")
    assert db.revocations == [(ADMIN_ID,)]
    assert db.sessions == []


class _BackupCodeDB:
    """DB double for the backup-code branch whose consume CAS loses."""

    def __init__(self, backup_codes_hash: str):
        self.row = {
            "totp_secret": pyotp.random_base32(),
            "totp_secret_encrypted": None,
            "backup_codes": None,
            "backup_codes_hash": backup_codes_hash,
            "otp_last_used_code": None,
            "otp_last_used_at": None,
        }
        self.revocations = []

    def fetch_one(self, sql, params=None):
        # This double models an install with no linked auth_users row, so the
        # live-owner gate in create_session finds nothing to block on.
        if "auth_users" in sql:
            return None
        return dict(self.row)

    def execute(self, sql, params=None):
        # The code was verified above, but a concurrent redemption already
        # consumed it: the compare-and-set matches zero rows.
        if "SET backup_codes_hash = ?" in sql:
            return SimpleNamespace(rowcount=0)
        if sql.startswith("DELETE FROM admin_sessions"):
            self.revocations.append(tuple(params))
            return SimpleNamespace(rowcount=1)
        return SimpleNamespace(rowcount=1)


def _backup_blob(code: str) -> str:
    return json.dumps([hashlib.sha256(code.lower().encode()).hexdigest()])


def test_backup_code_replay_revokes_admin_session_family(mixin):
    code = "ABCD1234"
    db = _BackupCodeDB(_backup_blob(code))
    mixin._db = db

    result = mixin.verify_otp(ADMIN_ID, code, "challenge-1")

    assert result.success is False
    assert "already used" in (result.error or "")
    # The session minted by the winning redemption is a leaked credential and
    # must not survive the replay.
    assert db.revocations == [(ADMIN_ID,)]


def test_wrong_backup_code_does_not_revoke(mixin):
    db = _BackupCodeDB(_backup_blob("ABCD1234"))
    mixin._db = db

    result = mixin.verify_otp(ADMIN_ID, "FFFFFFFF", "challenge-1")

    assert result.success is False
    # A guessed code never matched, so it must not trigger an admin-wide
    # logout primitive.
    assert db.revocations == []
