"""Audit: passkey challenge expiry must fail closed on corrupt/out-of-range values.

``verify_registration`` and ``verify_authentication`` compared the stored
``expires_at`` with a raw ``<`` operator. A corrupt, units-mismatched or
out-of-range (post-year-2100) expiry compared as "not expired", leaving a
challenge live far beyond its 5-minute TTL instead of rejecting it (or
raising a 500 on a non-numeric value). Route the read-time check through the
bounded, fail-closed ``is_expired`` helper.
"""

import time

import pytest

from src.core.auth.passkeys import WEBAUTHN_AVAILABLE, PasskeyManager
from src.core.auth.tokens import MAX_EXPIRY_MS


pytestmark = pytest.mark.skipif(
    not WEBAUTHN_AVAILABLE, reason="webauthn library not installed"
)


def _insert_challenge(db, *, challenge_id, expires_at, user_id, ctype, row_id):
    """Insert a challenge row with the given (possibly corrupt) expiry."""
    now = int(time.time() * 1000)
    db.execute(
        """INSERT INTO auth_passkey_challenges
           (id, challenge_id, user_id, challenge_type, challenge, expires_at,
            used, created_at)
           VALUES (?, ?, ?, ?, ?, ?, 0, ?)""",
        (row_id, challenge_id, user_id, ctype, b"\x00\x01", expires_at, now),
    )


@pytest.mark.parametrize(
    "corrupt_expiry",
    [
        MAX_EXPIRY_MS + 1,  # out-of-range (post-2100) integer -> "still live"
        "not-a-number",  # non-numeric -> raw '<' raises TypeError (500)
    ],
)
def test_verify_registration_rejects_corrupt_expiry(db, corrupt_expiry):
    passkey_manager = PasskeyManager(db)
    passkey_manager._ensure_tables()
    cid = f"corrupt-reg-{corrupt_expiry!s}"
    db.execute("DELETE FROM auth_passkey_challenges WHERE challenge_id = ?", (cid,))
    # user_id deliberately does not match the caller: with the bounded check
    # the expiry gate fires first ("Challenge expired"); with the old raw '<'
    # the corrupt expiry is accepted as live and the mismatch gate fires
    # instead ("Challenge user mismatch"), proving the test is non-vacuous.
    _insert_challenge(
        db,
        challenge_id=cid,
        expires_at=corrupt_expiry,
        user_id=424242,
        ctype="registration",
        row_id=990001 + len(str(corrupt_expiry)),
    )

    with pytest.raises(ValueError, match="Challenge expired"):
        passkey_manager.verify_registration(
            user_id=1, challenge_id=cid, credential_response={}
        )


@pytest.mark.parametrize(
    "corrupt_expiry",
    [
        MAX_EXPIRY_MS + 1,
        "not-a-number",
    ],
)
def test_verify_authentication_rejects_corrupt_expiry(db, corrupt_expiry):
    passkey_manager = PasskeyManager(db)
    passkey_manager._ensure_tables()
    cid = f"corrupt-auth-{corrupt_expiry!s}"
    db.execute("DELETE FROM auth_passkey_challenges WHERE challenge_id = ?", (cid,))
    _insert_challenge(
        db,
        challenge_id=cid,
        expires_at=corrupt_expiry,
        user_id=424242,
        ctype="authentication",
        row_id=991001 + len(str(corrupt_expiry)),
    )

    # After the expiry gate, authentication re-derives the credential id from
    # the (empty) response and rejects it; the old raw '<' would sail past the
    # expiry gate and surface that different error instead.
    with pytest.raises(ValueError, match="Challenge expired"):
        passkey_manager.verify_authentication(
            challenge_id=cid, credential_response={}
        )
