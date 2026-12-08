"""Race coverage for 2FA completion: one credential window, one session.

``complete_2fa`` redeems a TOTP through ``verify_totp_code``, which claims the
whole accepted window (three adjacent codes with ``valid_window=1``) before the
challenge is consumed. Two concurrent completions -- distinct challenges, so
the challenge CAS cannot decide between them -- must therefore still mint at
most one session: the second still-valid code from the same window has to lose
the shared claim.

The races are forced past the ``auth_users`` read with a barrier so both
workers verify against the same pre-claim snapshot; the window claim, not
thread scheduling, decides the winner.
"""

import threading
from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.totp import TOTPReplayCache
from src.tests._conftest.totp_clock import frozen_totp_time
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_2fa_user(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    with frozen_totp_time():
        assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    return user, setup.secret


def _adjacent_codes(secret):
    now = pyotp.totp.datetime.datetime.now()
    totp = pyotp.TOTP(secret)
    codes = [
        totp.at(now - timedelta(seconds=totp.interval)),
        totp.at(now),
        totp.at(now + timedelta(seconds=totp.interval)),
    ]
    assert len(set(codes)) == 3
    for code in codes:
        assert totp.verify(code, valid_window=1) is True
    return codes


def _race_completions(auth_manager, mgr, monkeypatch, user_id, codes):
    challenges = [
        mgr._create_2fa_challenge(user_id, None, None, None) for _ in codes
    ]
    read_barrier = threading.Barrier(len(codes))
    gate = {"on": True}
    real_fetch_one = mgr._db.fetch_one

    def gated_fetch_one(sql, params=()):
        result = real_fetch_one(sql, params)
        if gate["on"] and "FROM auth_users" in sql and "SELECT *" in sql and result:
            read_barrier.wait(timeout=10)
        return result

    monkeypatch.setattr(mgr._db, "fetch_one", gated_fetch_one)
    outcomes = []
    outcomes_lock = threading.Lock()

    def attempt(challenge, code):
        try:
            result = auth_manager.complete_2fa(challenge.token, code)
            outcome = ("success" if result.status.value == "success" else "fail", None)
        except TwoFactorInvalidError as exc:
            outcome = ("invalid", str(exc))
        except Exception as exc:  # pragma: no cover - surfaced in the assertion
            outcome = ("error", f"{type(exc).__name__}: {exc}")
        with outcomes_lock:
            outcomes.append(outcome)

    threads = [
        threading.Thread(target=attempt, args=(challenge, code))
        for challenge, code in zip(challenges, codes)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    gate["on"] = False
    assert not any(thread.is_alive() for thread in threads), "worker deadlocked"
    return outcomes


def _live_sessions(db, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ? AND revoked = 0",
        (user_id,),
    )
    return row["c"]


def test_concurrent_adjacent_codes_mint_one_session(
    auth_manager, db, monkeypatch
):
    monkeypatch.setattr(
        totp_module, "_replay_cache", TOTPReplayCache(ttl_seconds=90)
    )
    user, secret = _make_2fa_user(auth_manager, "race_window_user")
    mgr = auth_manager._get_manager()

    with frozen_totp_time():
        codes = _adjacent_codes(secret)
        outcomes = _race_completions(
            auth_manager, mgr, monkeypatch, user.id, codes
        )

    kinds = [outcome[0] for outcome in outcomes]
    assert kinds.count("success") == 1, f"exactly one window redemption: {outcomes}"
    assert kinds.count("invalid") == len(codes) - 1, outcomes
    assert _live_sessions(db, user.id) == 1


def test_concurrent_same_code_mints_one_session(auth_manager, db, monkeypatch):
    monkeypatch.setattr(
        totp_module, "_replay_cache", TOTPReplayCache(ttl_seconds=90)
    )
    user, secret = _make_2fa_user(auth_manager, "race_replay_user")
    mgr = auth_manager._get_manager()

    with frozen_totp_time():
        code = pyotp.TOTP(secret).now()
        outcomes = _race_completions(
            auth_manager, mgr, monkeypatch, user.id, [code, code]
        )

    kinds = [outcome[0] for outcome in outcomes]
    assert kinds.count("success") == 1, f"exactly one code redemption: {outcomes}"
    assert kinds.count("invalid") == 1, outcomes
    assert _live_sessions(db, user.id) == 1
