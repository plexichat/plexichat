"""Regression: passkey challenge owner id must be a genuine int to match caller.

``PasskeyManager.verify_registration`` rejected a foreign challenge with
``challenge_row["user_id"] != user_id`` against the authoritative
``auth_passkey_challenges`` row. A malformed-but-coercible value there (a
float id such as ``7.0``, or ``True``) compares equal to a *different*
caller's genuine integer id, so that caller is treated as the challenge
owner and can complete registration on a challenge issued to somebody else.
Only a genuine integer owner id from the authoritative row may attest to
challenge ownership.

Run with: pytest -n 0 src/tests/security/test_passkey_challenge_owner_strict_int.py
"""

import time
from types import SimpleNamespace

import pytest

from src.core.auth.passkeys import WEBAUTHN_AVAILABLE, PasskeyManager


pytestmark = pytest.mark.skipif(
    not WEBAUTHN_AVAILABLE, reason="webauthn library not installed"
)

_CHALLENGE_ID = "zb225-foreign-owner-challenge"


class _ChallengeRowDB:
    """DB double: one challenge row whose owner id is returned verbatim."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.writes = []

    def fetch_one(self, sql, params=()):
        if "FROM auth_passkey_challenges" in sql:
            return {
                "id": 9_920_001,
                "challenge_id": _CHALLENGE_ID,
                "user_id": self.owner_id,
                "challenge_type": "registration",
                "challenge": b"\x00\x01",
                # Computed per fetch: a module-level timestamp expires while
                # the full suite is still running (collection happens minutes
                # before this file executes under xdist).
                "expires_at": int(time.time() * 1000) + 300_000,
                "device_name": None,
                "used": 0,
            }
        if "FROM auth_users" in sql:
            return None
        return None

    def execute(self, sql, params=()):
        self.writes.append((sql, params))
        return SimpleNamespace(rowcount=0)


def _manager(db):
    # No EncryptionManager needed: the owner gate rejects before any crypto.
    return PasskeyManager(db)


@pytest.mark.parametrize(
    "stored_owner,caller_id",
    [
        (7.0, 7),
        (True, 1),
        (1.0, 1),
    ],
)
def test_coerced_challenge_owner_cannot_register(stored_owner, caller_id):
    """A non-int-but-coercible owner id must not authorize a foreign caller."""
    db = _ChallengeRowDB(stored_owner)
    # Verification never reaches WebAuthn: the owner gate must reject first.
    with pytest.raises(ValueError, match="Challenge user mismatch"):
        _manager(db).verify_registration(
            user_id=caller_id, challenge_id=_CHALLENGE_ID, credential_response={}
        )
    assert not db.writes


def test_genuine_int_owner_reaches_verification():
    """A genuine int owner id still passes the owner gate (control)."""
    db = _ChallengeRowDB(7)
    # The genuine owner gets past the ownership check and fails later in
    # WebAuthn verification (empty credential response), not at the gate.
    with pytest.raises(ValueError, match="Registration verification failed"):
        _manager(db).verify_registration(
            user_id=7, challenge_id=_CHALLENGE_ID, credential_response={}
        )
