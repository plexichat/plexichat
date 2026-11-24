"""Pin timing equalization on the resend-verification *throttle* early return.

N1561 (513970e17) added a dummy Argon2 verification to the missing-address and
already-verified early returns of ``resend_verification``. The per-address
throttle return was left out: once an existing, unverified address has spent
its three verification emails per hour, the manager returns immediately -- no
token generation, no DB writes, no mail -- while a *nonexistent* address still
runs the dummy KDF. A caller can send four requests to a guessed address and
read account existence from the fourth response's latency.

The tests count operations instead of wall-clock time (no flakes) and are
non-vacuous: they first prove the throttle branch really was taken (no extra
mail, no new token row) before asserting the compensating KDF ran.
"""

import uuid
from unittest.mock import patch

from src.core.auth._lazy import _get_auth_manager
from src.utils import encryption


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


def _manager():
    return _get_auth_manager().get_instance()


def _unverified_user(db, auth_manager, email):
    # Registration itself must not create a verification token or send mail.
    _manager().email_sender = None
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            f"throttle_timing_{uuid.uuid4().hex[:8]}", email, "Password123!"
        )
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    return user


def _verification_token_count(db, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS cnt FROM auth_email_tokens "
        "WHERE user_id = ? AND token_type = 'verify_email'",
        (user_id,),
    )
    return row["cnt"]


def test_throttled_address_runs_dummy_kdf_ballast(db, auth_manager, email_sender):
    """The throttle early return must not be faster than the missing-address one."""
    mgr = _manager()
    email = f"throttle_timing_{uuid.uuid4().hex[:10]}@test.local"
    user = _unverified_user(db, auth_manager, email)
    mgr.email_sender = email_sender

    # Spend the three-email-per-hour budget.
    for _ in range(3):
        assert mgr.resend_verification(email) is True
    assert email_sender.send.call_count == 3

    recorder = _RecordingCrypto(mgr.crypto)
    mgr.crypto = recorder

    tokens_before = _verification_token_count(db, user.id)
    assert mgr.resend_verification(email) is True

    # Non-vacuity: the fourth call really took the throttle branch, not a
    # normal resend (which would mint another token and send another mail).
    assert email_sender.send.call_count == 3
    assert _verification_token_count(db, user.id) == tokens_before

    assert recorder.verify_calls, (
        "throttled-address early return skipped the dummy Argon2 ballast; "
        "a nonexistent address still pays it, leaking account existence via timing"
    )
    assert recorder.verify_calls[0] == ("x", mgr._dummy_password_hash)


def test_unknown_address_pays_the_same_dummy_kdf(db, auth_manager, email_sender):
    """Control for the comparison: the missing-address path already pays it."""
    mgr = _manager()
    mgr.email_sender = email_sender
    recorder = _RecordingCrypto(mgr.crypto)
    mgr.crypto = recorder

    unknown = f"ghost_{uuid.uuid4().hex[:10]}@test.local"
    assert mgr.resend_verification(unknown) is True

    assert recorder.verify_calls == [("x", mgr._dummy_password_hash)]
