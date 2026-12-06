"""Admin OTP disable must revoke every outstanding admin session.

``disable_otp`` flipped ``totp_enabled`` off and set ``must_setup_otp = 1``
but left every ``admin_sessions`` row live. ``validate_session`` checks only
the token hash, expiry and the linked account lock flag -- never OTP state --
so a session minted under the old second factor kept full admin access after
the disable, bypassing the forced OTP re-enrollment and surviving a
compromise-driven disable (the user-facing ``disable_2fa`` and the admin
password-change path both revoke sessions on the equivalent transition).

Pin that a successful disable deletes this admin's session rows, and that a
failed verification deletes nothing (revocation only follows a proven
password + code).
"""

import hashlib
import json
from unittest.mock import MagicMock

import pytest

from src.core.admin.auth import otp_setup_mixin as osm
from src.core.admin.auth import helpers as admin_helpers

CODE = "DEADBEEF"
_ADMIN_ID = 4242


def _digest(code: str) -> str:
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


@pytest.fixture
def mixin(monkeypatch):
    row = {
        "username": "admin",
        "totp_enabled": True,
        "must_setup_otp": False,
        "backup_codes": None,
        "backup_codes_hash": json.dumps([_digest(CODE)]),
        "totp_secret": "SECRET",
        "totp_secret_encrypted": None,
        "password_hash": "hash",
    }

    def _verify_pw(db, admin_id, password):
        return True, row, ""

    monkeypatch.setattr(osm, "_verify_admin_password", _verify_pw)
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)
    monkeypatch.setattr(osm, "_check_admin_otp_budget", lambda *a, **k: True)
    monkeypatch.setattr(admin_helpers, "_check_otp_attempt_limit", lambda *a, **k: True)
    # TOTP never matches, so the hashed backup-code branch is under test.
    fake_totp = MagicMock()
    fake_totp.verify.return_value = False
    monkeypatch.setattr(osm.pyotp, "TOTP", lambda secret: fake_totp)

    obj = object.__new__(osm.OTPSetupMixin)
    db = MagicMock()
    db.execute.return_value.rowcount = 1
    obj._db = db
    return obj


def _session_deletes(db):
    return [
        call
        for call in db.execute.call_args_list
        if "DELETE FROM admin_sessions" in " ".join(call.args[0].split())
    ]


def test_disable_otp_revokes_admin_sessions(mixin):
    ok, message = mixin.disable_otp(_ADMIN_ID, "password", CODE)

    assert ok is True
    assert message == "OTP disabled"
    deletes = _session_deletes(mixin._db)
    assert len(deletes) == 1
    # Scalar: bound to this admin only, positioned as a positional parameter.
    assert deletes[0].args[1] == (_ADMIN_ID,)


def test_failed_disable_otp_revokes_nothing(mixin):
    ok, _message = mixin.disable_otp(_ADMIN_ID, "password", "WRONGCODE")

    assert ok is False
    assert _session_deletes(mixin._db) == []
