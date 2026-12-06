"""Pin timing equalization on the enumeration-safe resend-verification path.

POST /auth/resend-verification returns an identical body whether or not the
address exists, so the only remaining enumeration oracle is response *time*.
An existing, unverified address pays for a throttle query, token generation,
two DB writes and an outbound email; a nonexistent (or already-verified)
address returns immediately with no compensating work.

Every other public enumeration-safe flow (login, request-password-reset,
verify_user_password) runs a dummy Argon2 verification on its early-return
path to equalize timing. resend_verification must do the same.
"""

import uuid
from unittest.mock import patch

from src.utils import encryption


def _register_unverified(auth_manager, db):
    """Create an account whose email is unverified so resend does real work."""
    unique = uuid.uuid4().hex[:10]
    email = f"resend_timing_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(f"resend_timing_{unique}", email, "TestPass123!")
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    return user, email


class _RecordingCrypto:
    """Count verify_password calls while delegating everything to the real crypto."""

    def __init__(self, real):
        self._real = real
        self.verify_calls = []

    def verify_password(self, password, hash_str):
        self.verify_calls.append((password, hash_str))
        return self._real.verify_password(password, hash_str)

    def __getattr__(self, name):
        return getattr(self._real, name)


class TestResendVerificationTiming:
    def test_unknown_address_skips_expensive_work_existing_address_does(
        self, db, auth_manager, email_sender
    ):
        """Non-vacuous divergence proof: only the found path sends email/DB work.

        The route hides existence in the response body; this pins that the two
        paths still differ in the work they perform, which is what timing
        equalization has to compensate for.
        """
        mgr = auth_manager._get_manager()
        mgr.email_sender = email_sender
        _user, email = _register_unverified(auth_manager, db)

        email_sender.send.reset_mock()
        assert (
            mgr.resend_verification(f"resend_ghost_{uuid.uuid4().hex[:10]}@test.local")
            is True
        )
        assert email_sender.send.call_count == 0, "unknown address must not send mail"

        assert mgr.resend_verification(email) is True
        assert email_sender.send.call_count == 1, (
            "existing unverified address sends mail"
        )

    def test_unknown_address_runs_dummy_kdf_ballast(
        self, db, auth_manager, email_sender
    ):
        """The early-return path must run the same dummy Argon2 verify as login.

        Without this, a nonexistent address returns in microseconds while a
        real one runs token generation, DB writes and an email send, leaking
        account existence through response time.
        """
        mgr = auth_manager._get_manager()
        mgr.email_sender = email_sender
        recorder = _RecordingCrypto(mgr.crypto)
        mgr.crypto = recorder

        unknown = f"resend_ghost_{uuid.uuid4().hex[:10]}@test.local"
        assert mgr.resend_verification(unknown) is True

        assert recorder.verify_calls, (
            "nonexistent-address early return skipped the dummy-hash KDF ballast "
            "that equalizes timing with the found-user path"
        )
        password, hash_str = recorder.verify_calls[0]
        assert password == "x"
        assert hash_str == mgr._dummy_password_hash

    def test_already_verified_address_runs_dummy_kdf_ballast(
        self, db, auth_manager, email_sender
    ):
        """The already-verified early return is just as silent to an attacker."""
        mgr = auth_manager._get_manager()
        mgr.email_sender = email_sender
        _user, email = _register_unverified(auth_manager, db)
        db.execute(
            "UPDATE auth_users SET email_verified = 1 WHERE email_index = ?",
            (mgr.crypto.blind_index(email, "user_email"),),
        )

        recorder = _RecordingCrypto(mgr.crypto)
        mgr.crypto = recorder

        assert mgr.resend_verification(email) is True
        assert recorder.verify_calls, (
            "already-verified early return skipped the timing ballast"
        )
