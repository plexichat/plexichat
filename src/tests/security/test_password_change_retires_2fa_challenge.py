"""A password change/reset must retire outstanding single-use 2FA challenges.

``change_password`` and ``reset_password`` are credential transitions: in one
transaction they consume OAuth grants and authorization codes, sessions, admin
sessions, trusted devices and outstanding password-reset links. A 2FA login
challenge is itself a single-use bearer credential, minted only after a
successful password check and exchanged by ``complete_2fa`` for a brand-new
session. It was the one credential derived from the old password that the
transition left live: ``complete_2fa`` re-checks account state (lock, deletion
freeze, 2FA-enabled, email-verified) but never the password that authorised the
challenge, so a challenge captured before the rotation still minted a session
afterwards. Pin both password-change paths to consume every unused challenge
inside the SAME transaction as the hash write.
"""

import datetime
import time
import uuid

import pyotp
import pytest

import src.core.auth.totp as totp_module
from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.tokens import create_email_token
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _seed_2fa_user(auth_manager, username, password="TestPass123!"):
    user = auth_manager.register(username, f"{username}@example.com", password)
    setup = auth_manager.setup_2fa(user.id)
    with frozen_totp_time():
        assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    return user, setup.secret


def _new_challenge(auth_manager, uid):
    mgr = auth_manager._get_manager()
    return mgr._create_2fa_challenge(uid, None, None, None)


def _used(db, cid):
    row = db.fetch_one("SELECT used FROM auth_2fa_challenges WHERE id = ?", (cid,))
    assert row is not None
    return int(row["used"])


def _fresh_code(secret, seconds_ahead=0):
    # Generate under a pinned pyotp clock, verify under the real clock (the
    # helper only patches pyotp, never the replay cache's clock).
    base = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    with frozen_totp_time(base + datetime.timedelta(seconds=seconds_ahead)):
        return pyotp.TOTP(secret).now()


def _isolated_replay_cache(monkeypatch):
    # Each test owns its replay claims so a sibling test's consumed TOTP window
    # cannot make these assertions order-dependent.
    monkeypatch.setattr(
        totp_module, "_replay_cache", totp_module.TOTPReplayCache(ttl_seconds=90)
    )


def test_change_password_retires_outstanding_2fa_challenge(
    db, auth_manager, monkeypatch
):
    _isolated_replay_cache(monkeypatch)
    user, secret = _seed_2fa_user(auth_manager, "sec_z4_change_pw")
    challenge = _new_challenge(auth_manager, user.id)
    assert _used(db, challenge.id) == 0  # non-vacuous: live before the rotation

    assert (
        auth_manager.change_password(user.id, "TestPass123!", "NewSecure456!") is True
    )

    assert _used(db, challenge.id) == 1, (
        "password change must retire the outstanding 2FA challenge"
    )
    with pytest.raises(TokenInvalidError):
        auth_manager.complete_2fa(challenge.token, _fresh_code(secret))

    # Control: a challenge minted AFTER the rotation still works, proving the
    # refusal above is specific to the stale (pre-change) challenge and not an
    # unrelated breakage of this account's 2FA setup.
    fresh = _new_challenge(auth_manager, user.id)
    assert _used(db, fresh.id) == 0
    # Pin pyotp's clock for the mint-and-verify pair: an unpinned 35s offset
    # could straddle two time steps and be rejected as "Invalid code" late in
    # a long suite run.
    with frozen_totp_time():
        result = auth_manager.complete_2fa(fresh.token, pyotp.TOTP(secret).now())
    assert result.status.value == "success"


def test_reset_password_retires_outstanding_2fa_challenge(
    db, auth_manager, monkeypatch
):
    _isolated_replay_cache(monkeypatch)
    user, secret = _seed_2fa_user(auth_manager, "sec_z4_reset_pw")
    challenge = _new_challenge(auth_manager, user.id)
    assert _used(db, challenge.id) == 0  # non-vacuous: live before the rotation

    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user.id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    assert auth_manager.reset_password(full_token, "ResetSecure789!") is True

    assert _used(db, challenge.id) == 1, (
        "password reset must retire the outstanding 2FA challenge"
    )
    with pytest.raises(TokenInvalidError):
        auth_manager.complete_2fa(challenge.token, _fresh_code(secret))

    fresh = _new_challenge(auth_manager, user.id)
    assert _used(db, fresh.id) == 0
    with frozen_totp_time():
        result = auth_manager.complete_2fa(fresh.token, pyotp.TOTP(secret).now())
    assert result.status.value == "success"
