"""Race coverage for the 2FA TOTP whole-window claim.

``verify_totp_code`` accepts ``valid_window=1`` (three adjacent codes), so it
claims every code of the accepted window with the same atomic single-winner
primitive as the presented code. These tests drive that claim from concurrent
callers and across two cache instances sharing one database -- the deployment
shape where two workers must not both accept a code from one window.

The database-backed claim is exercised on purpose: with no Valkey configured
``insert_or_ignore`` is the only cross-worker authority, and a race there is
exactly how two 2FA logins used to be minted from one credential window.
"""

import datetime
import threading
from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.totp import TOTPReplayCache, verify_totp_code
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.security, pytest.mark.unit]

USER_ID = 987_650_001


def _no_shared_cache():
    """Force the shared-database claim path (no Valkey)."""
    return patch("src.core.database.valkey_client.get_client", return_value=None)


def _adjacent_codes(secret):
    """Three distinct codes pyotp accepts at the frozen instant."""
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


def _attached_workers(db, count=2):
    """``count`` cache instances (workers) that all claim in one database."""
    workers = [TOTPReplayCache(ttl_seconds=90) for _ in range(count)]
    for worker in workers:
        worker.set_db(db)
        assert worker._ensure_db_table() is True
    return workers


def test_concurrent_same_code_across_workers_has_one_winner(db):
    workers = _attached_workers(db)
    barrier = threading.Barrier(len(workers))
    outcomes = []
    outcomes_lock = threading.Lock()

    def attempt(worker):
        barrier.wait(timeout=10)
        claimed = worker.check_and_mark(USER_ID, "123456", purpose="login")
        with outcomes_lock:
            outcomes.append(claimed)

    with _no_shared_cache():
        threads = [
            threading.Thread(target=attempt, args=(worker,)) for worker in workers
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)

    assert not any(thread.is_alive() for thread in threads), "worker deadlocked"
    assert sorted(outcomes) == [False, True], (
        f"one code must have exactly one cross-worker winner: {outcomes}"
    )


def test_concurrent_adjacent_codes_accept_exactly_one(monkeypatch, db):
    cache = _attached_workers(db, count=1)[0]
    monkeypatch.setattr(totp_module, "_replay_cache", cache)
    secret = pyotp.random_base32()
    outcomes = []
    outcomes_lock = threading.Lock()

    with frozen_totp_time():
        codes = _adjacent_codes(secret)
        barrier = threading.Barrier(len(codes))

        def attempt(code):
            barrier.wait(timeout=10)
            accepted = verify_totp_code(
                secret,
                code,
                user_id=USER_ID,
                purpose="login",
                acting_user_id=USER_ID,
            )
            with outcomes_lock:
                outcomes.append(accepted)

        with _no_shared_cache():
            threads = [
                threading.Thread(target=attempt, args=(code,)) for code in codes
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)

    assert not any(thread.is_alive() for thread in threads), "worker deadlocked"
    assert outcomes.count(True) == 1, (
        f"one validity window must authorize exactly one step-up: {outcomes}"
    )
    assert outcomes.count(False) == len(codes) - 1


def test_partially_claimed_window_fails_closed(monkeypatch, db):
    """A window marker owned by someone else refuses the code, not accepts it."""
    cache = _attached_workers(db, count=1)[0]
    monkeypatch.setattr(totp_module, "_replay_cache", cache)
    secret = pyotp.random_base32()

    with frozen_totp_time():
        code = pyotp.TOTP(secret).now()
        step = int(totp_module.time.time()) // 30
        with _no_shared_cache():
            assert (
                cache.check_and_mark(
                    USER_ID,
                    f"#win:{step}",
                    purpose="login",
                    acting_user_id=USER_ID,
                )
                is True
            )
            assert (
                verify_totp_code(
                    secret,
                    code,
                    user_id=USER_ID,
                    purpose="login",
                    acting_user_id=USER_ID,
                )
                is False
            ), "a code whose window could not be exclusively claimed must fail"


def test_window_rolls_forward_only_after_the_accepted_range(monkeypatch, db):
    """Overlapping windows stay refused; a non-overlapping one is accepted."""
    cache = _attached_workers(db, count=1)[0]
    monkeypatch.setattr(totp_module, "_replay_cache", cache)
    secret = pyotp.random_base32()
    base = 1_800_000_000

    def accepted_at(offset):
        instant = base + offset
        monkeypatch.setattr(totp_module.time, "time", lambda: instant)
        code = pyotp.TOTP(secret).at(instant)
        with frozen_totp_time(datetime.datetime.fromtimestamp(instant)):
            with _no_shared_cache():
                return verify_totp_code(
                    secret,
                    code,
                    user_id=USER_ID,
                    purpose="login",
                    acting_user_id=USER_ID,
                )

    assert accepted_at(0) is True
    # One step later the window still overlaps the consumed one (step+1).
    assert accepted_at(30) is False
    # Two steps later every marker of the new window is outside the old use.
    assert accepted_at(90) is True
