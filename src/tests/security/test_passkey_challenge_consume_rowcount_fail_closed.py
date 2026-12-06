"""Regression: WebAuthn challenge single-use consume must fail closed when the
affected-row count is unavailable.

Both ``PasskeyManager.verify_registration`` and ``.verify_authentication``
guarded the conditional ``UPDATE ... SET used = 1 WHERE ... AND used = 0`` with
``if cursor.rowcount == 0``.  A DB-API driver may report ``None`` or ``-1``
instead of an affected-row count; ``None == 0`` and ``-1 == 0`` are False, so a
request that *lost* the single-winner claim still proceeded.  Two concurrent
verifications of one captured challenge could therefore both mint a passkey /
session.  The guard must deny anything but an affirmative ``>= 1`` count,
matching the WS-ticket and password-reset consume paths.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.auth.passkeys import PasskeyManager

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _ChallengeDB:
    """Minimal DB double: fixed challenge/credential rows + tunable rowcount."""

    def __init__(self, reported_rowcount):
        self.reported_rowcount = reported_rowcount
        self.consume_calls = []

    def fetch_one(self, sql, params=None):
        text = str(sql)
        if "auth_passkey_challenges" in text:
            return {
                "id": 7,
                "challenge_id": "challenge-1",
                "user_id": 1,
                "challenge_type": "authentication",
                "challenge": b"challenge-bytes",
                "expires_at": 4102444800000,
                "used": 0,
                "device_name": "device",
            }
        if "auth_passkeys" in text:
            return {
                "id": 9,
                "user_id": 1,
                "credential_id": "credential-1",
                "credential_public_key": b"public-key",
                "sign_count": 0,
                "device_name": "device",
                "backed_up": False,
                "revoked": 0,
            }
        return None

    def execute(self, sql, params=None):
        text = str(sql)
        if "auth_passkey_challenges" in text and "used = 1" in text:
            self.consume_calls.append(text)
        return _Cursor(self.reported_rowcount)


def _manager(reported_rowcount):
    db = _ChallengeDB(reported_rowcount)
    mgr = PasskeyManager(db, crypto=object())
    mgr._rp_id = "chat.example.com"
    mgr._config = {"origin": "https://chat.example.com"}
    return mgr, db


def _auth_verification():
    return SimpleNamespace(new_sign_count=1)


def _reg_verification():
    return SimpleNamespace(
        credential_id=b"credential-1",
        credential_public_key=b"public-key",
        sign_count=0,
        aaguid=None,
        credential_device_type=None,
        credential_backed_up=None,
    )


@pytest.mark.parametrize("reported_rowcount", [None, -1, 0])
def test_authentication_consume_denies_unknown_rowcount(reported_rowcount):
    mgr, db = _manager(reported_rowcount)
    with (
        patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True),
        patch(
            "src.core.auth.passkeys.verify_authentication_response",
            return_value=_auth_verification(),
        ),
    ):
        with pytest.raises(ValueError, match="already used"):
            mgr.verify_authentication("challenge-1", {"id": "credential-1"})
    # The single conditional UPDATE was still attempted (no TOCTOU bypass).
    assert len(db.consume_calls) == 1


@pytest.mark.parametrize("reported_rowcount", [None, -1, 0])
def test_registration_consume_denies_unknown_rowcount(reported_rowcount):
    mgr, db = _manager(reported_rowcount)
    with (
        patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True),
        patch(
            "src.core.auth.passkeys.verify_registration_response",
            return_value=_reg_verification(),
        ),
    ):
        with pytest.raises(ValueError, match="already used"):
            mgr.verify_registration(1, "challenge-1", {"id": "credential-1"})
    assert len(db.consume_calls) == 1


def test_authentication_consume_affirmative_rowcount_still_accepted():
    mgr, _ = _manager(1)
    with (
        patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True),
        patch(
            "src.core.auth.passkeys.verify_authentication_response",
            return_value=_auth_verification(),
        ),
    ):
        result = mgr.verify_authentication("challenge-1", {"id": "credential-1"})
    assert result["user_id"] == 1
