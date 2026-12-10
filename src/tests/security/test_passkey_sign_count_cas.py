"""Regression guard: the passkey sign counter must advance by compare-and-swap.

``webauthn.verify_authentication_response`` rejects an assertion whose counter
is not greater than ``credential_current_sign_count`` -- the value the server
read from ``auth_passkeys`` before verifying.  The server then wrote the new
counter back unconditionally::

    UPDATE auth_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?

Two assertions verified against the same stored counter can therefore both
commit, and a slow request can overwrite a newer counter with an older value.
Either one reopens the clone/replay window the counter check exists to close.
The advance must be conditional on the value the assertion was verified
against, and must fail closed when it loses the race.
"""

import inspect
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.auth.passkeys import PasskeyManager

pytestmark = [pytest.mark.security, pytest.mark.unit]

# The counter the credential row carries when the assertion is verified.
STORED_SIGN_COUNT = 5
# What the authenticator reports in this assertion (must be greater).
ASSERTED_SIGN_COUNT = 6


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _SignCountDB:
    """Fixed challenge/credential rows; tunable rowcount for the counter write."""

    def __init__(self, reported_rowcount):
        self.reported_rowcount = reported_rowcount
        self.sign_count_updates = []

    def fetch_one(self, sql, params=None):
        text = str(sql)
        if "auth_passkey_challenges" in text:
            return {
                "id": 7,
                "challenge_id": "challenge-1",
                "user_id": None,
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
                "sign_count": STORED_SIGN_COUNT,
                "device_name": "device",
                "backed_up": False,
                "revoked": 0,
            }
        raise AssertionError(f"unexpected read: {text}")

    def execute(self, sql, params=None):
        text = str(sql)
        if "auth_passkey_challenges" in text and "used = 1" in text:
            return _Cursor(1)
        if "auth_passkeys" in text and "SET sign_count" in text:
            self.sign_count_updates.append((text, params))
            return _Cursor(self.reported_rowcount)
        raise AssertionError(f"unexpected write: {text}")


def _manager(reported_rowcount):
    db = _SignCountDB(reported_rowcount)
    mgr = PasskeyManager(db, crypto=object())
    mgr._rp_id = "chat.example.com"
    mgr._config = {"origin": "https://chat.example.com"}
    return mgr, db


def _verify(mgr):
    with (
        patch("src.core.auth.passkeys.WEBAUTHN_AVAILABLE", True),
        patch(
            "src.core.auth.passkeys.verify_authentication_response",
            return_value=SimpleNamespace(new_sign_count=ASSERTED_SIGN_COUNT),
        ),
    ):
        return mgr.verify_authentication("challenge-1", {"id": "credential-1"})


def test_sign_count_advance_is_conditional_on_verified_value():
    mgr, db = _manager(1)

    result = _verify(mgr)

    assert result["user_id"] == 1
    assert len(db.sign_count_updates) == 1
    sql, params = db.sign_count_updates[0]
    assert "AND sign_count = ?" in " ".join(sql.split())
    assert params[0] == ASSERTED_SIGN_COUNT
    assert params[2] == 9  # credential row id
    assert params[3] == STORED_SIGN_COUNT  # compared against the verified value


@pytest.mark.parametrize(
    "reported_rowcount",
    [None, -1, 0, False, True],
    ids=["none", "negative", "zero", "false", "true"],
)
def test_lost_sign_count_race_fails_closed(reported_rowcount):
    """A DB wrapper's non-count (incl. bool) must not authorize the login."""
    mgr, db = _manager(reported_rowcount)

    with pytest.raises(ValueError, match="counter changed"):
        _verify(mgr)

    # The guarded write was really attempted; there is no unguarded fallback.
    assert len(db.sign_count_updates) == 1


def test_sign_count_guard_excludes_bool_in_committed_source():
    source = inspect.getsource(PasskeyManager.verify_authentication)
    segment = source[source.index("sign_count_rowcount") :]
    assert "AND sign_count = ?" in source
    assert "not isinstance(sign_count_rowcount, int)" in segment
    assert "isinstance(sign_count_rowcount, bool)" in segment
    assert "sign_count_rowcount < 1" in segment
