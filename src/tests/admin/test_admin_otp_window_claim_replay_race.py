"""Replay/window/race coverage for the admin OTP single-use claim.

``admin_users.otp_last_used_code``/``otp_last_used_at`` are the single-use
authority shared by admin login, OTP setup and OTP disable. The credential
snapshot CAS (TOTP secret / password rotated between the verification read and
the write) is covered separately; these tests pin the remaining properties of
the code claim itself:

* one accepted TOTP window is one credential -- a *different* still-valid code
  from the same window is refused across flows (setup -> login, login ->
  disable), not just the exact code string,
* the window floor is a rolling boundary: a previous use exactly
  ``ADMIN_TOTP_WINDOW_MS`` old is still inside the window, one millisecond
  older is not,
* concurrent verifications of one window have exactly one winner,
* ``begin_otp_setup`` starts a new credential epoch and clears the claim,
* a driver that cannot report an affected-row count is a failure, never a
  success.
"""

import datetime
import json
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock

import pyotp
import pytest

from src.core.admin.auth import otp_mixin as om
from src.core.admin.auth import otp_setup_mixin as osm
from src.core.auth.totp import hash_backup_codes
from src.tests._conftest.totp_clock import frozen_totp_time

ADMIN_ID = 700_101
FROZEN_INSTANT = datetime.datetime(2026, 1, 1, 12, 0, 0)


def _frozen_timestamp() -> int:
    return int(FROZEN_INSTANT.replace(tzinfo=datetime.timezone.utc).timestamp())


def _adjacent_codes(secret):
    """Two distinct codes pyotp accepts at the frozen instant."""
    totp = pyotp.TOTP(secret)
    ts = _frozen_timestamp()
    current = totp.at(ts)
    adjacent = totp.at(ts + 30)
    assert current != adjacent
    with frozen_totp_time(FROZEN_INSTANT):
        assert totp.verify(current, valid_window=1) is True
        assert totp.verify(adjacent, valid_window=1) is True
    return current, adjacent


class _WindowDB:
    """``admin_users`` double that enforces the real claim predicates.

    ``otp_last_used_code`` CAS, the window floor and the secret snapshot are
    enforced only when the production SQL actually carries them, so the flow
    tests fail on a tree that lost the guard. ``claim_barrier`` forces two
    verifiers into the claim together for the race tests.
    """

    def __init__(self, secret, *, totp_enabled=1, password_hash="argon-old"):
        self.secret = secret
        self.lock = threading.Lock()
        self.row = {
            "username": "admin",
            "email": "admin@example.com",
            "totp_secret": secret,
            "totp_secret_encrypted": None,
            "backup_codes": None,
            "backup_codes_hash": None,
            "otp_last_used_code": None,
            "otp_last_used_at": None,
            "password_hash": password_hash,
            "totp_enabled": totp_enabled,
            "must_setup_otp": 0,
        }
        self.claim_barrier = None
        self.backup_barrier = None
        self.enable_rowcount = "real"
        self.session_deletes = 0
        self.statements = []

    def fetch_one(self, sql, params=None):
        with self.lock:
            return dict(self.row)

    def _claim(self, sql, params):
        # Setup/disable carry (code, now, id, code, floor, secret); login also
        # writes last_login between the timestamp and the id. Each predicate is
        # enforced only when the production SQL actually carries it.
        code, now_ms = params[0], params[1]
        previous = self.row["otp_last_used_code"]
        last_at = self.row["otp_last_used_at"]
        ok = previous is None or previous != code
        if "otp_last_used_at IS NULL OR otp_last_used_at <=" in sql:
            floor = (
                params[-2]
                if "COALESCE(totp_secret_encrypted" in sql
                else params[-1]
            )
            ok = ok and (last_at is None or last_at <= floor)
        if "COALESCE(totp_secret_encrypted" in sql:
            ok = ok and (self.row["totp_secret_encrypted"] or "") == params[-1]
        if "totp_enabled = 1" in sql:
            ok = ok and bool(self.row["totp_enabled"])
        if ok:
            self.row["otp_last_used_code"] = code
            self.row["otp_last_used_at"] = now_ms
        return SimpleNamespace(rowcount=1 if ok else 0)

    def execute(self, sql, params=None):
        params = tuple(params or ())
        self.statements.append(sql)
        if sql.lstrip().startswith("UPDATE admin_users") and (
            "otp_last_used_code = ?" in sql
        ):
            if self.claim_barrier is not None:
                self.claim_barrier.wait(timeout=10)
            with self.lock:
                return self._claim(sql, params)
        if "SET backup_codes_hash = ?, last_login = ?" in sql:
            if self.backup_barrier is not None:
                self.backup_barrier.wait(timeout=10)
            with self.lock:
                ok = (self.row["backup_codes_hash"] or "") == params[-1]
                if ok:
                    self.row["backup_codes_hash"] = params[0]
                return SimpleNamespace(rowcount=1 if ok else 0)
        with self.lock:
            if sql.startswith("DELETE FROM admin_sessions"):
                self.session_deletes += 1
                return SimpleNamespace(rowcount=1)
            if "SET totp_enabled = 1" in sql:
                if self.enable_rowcount != "real":
                    return SimpleNamespace(rowcount=self.enable_rowcount)
                ok = (self.row["totp_secret_encrypted"] or "") == params[-1]
                if ok:
                    self.row["totp_enabled"] = 1
                    self.row["must_setup_otp"] = 0
                    self.row["backup_codes_hash"] = params[0]
                return SimpleNamespace(rowcount=1 if ok else 0)
            if "SET totp_enabled = 0" in sql:
                ok = bool(self.row["totp_enabled"])
                ok = ok and (self.row["totp_secret_encrypted"] or "") == params[-2]
                ok = ok and (self.row["password_hash"] or "") == params[-1]
                if ok:
                    self.row["totp_enabled"] = 0
                    self.row["totp_secret_encrypted"] = None
                    self.row["backup_codes_hash"] = None
                return SimpleNamespace(rowcount=1 if ok else 0)
            if "SET backup_codes = NULL, backup_codes_hash = ?" in sql:
                ok = bool(self.row["totp_enabled"])
                ok = ok and (self.row["password_hash"] or "") == params[-1]
                if ok:
                    self.row["backup_codes_hash"] = params[0]
                return SimpleNamespace(rowcount=1 if ok else 0)
            if "otp_last_used_at = NULL" in sql:
                self.row["totp_secret_encrypted"] = params[0]
                self.row["totp_secret"] = None
                self.row["totp_enabled"] = 0
                self.row["must_setup_otp"] = 1
                self.row["backup_codes_hash"] = None
                self.row["otp_last_used_code"] = None
                self.row["otp_last_used_at"] = None
                return SimpleNamespace(rowcount=1)
            return SimpleNamespace(rowcount=1)


def _otp_mixin(monkeypatch, db):
    monkeypatch.setattr(om, "_validate_otp_challenge", lambda *a, **k: True)
    monkeypatch.setattr(om, "_consume_otp_challenge", lambda *a, **k: None)
    monkeypatch.setattr(om, "_check_otp_attempt_limit", lambda *a, **k: True)
    monkeypatch.setattr(om, "_check_admin_otp_budget", lambda *a, **k: True)
    obj = object.__new__(om.OTPMixin)
    obj._db = db
    obj.create_session = MagicMock(return_value="session-token")
    obj.check_password_change_required = MagicMock(return_value=False)
    return obj


def _setup_mixin(monkeypatch, db):
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)
    monkeypatch.setattr(osm, "_check_admin_otp_budget", lambda *a, **k: True)
    monkeypatch.setattr(
        "src.core.admin.auth.helpers._check_otp_attempt_limit",
        lambda *a, **k: True,
    )
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda *a, **k: (True, dict(db.row), ""),
    )
    obj = object.__new__(osm.OTPSetupMixin)
    obj._db = db
    return obj


def test_setup_then_login_with_adjacent_code_is_refused(monkeypatch):
    """A window consumed by setup cannot authorize the following login."""
    secret = pyotp.random_base32()
    db = _WindowDB(secret, totp_enabled=0)
    mixin = _otp_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        current, adjacent = _adjacent_codes(secret)
        first = mixin.verify_otp_setup(ADMIN_ID, current, "setup-challenge")
        second = mixin.verify_otp(ADMIN_ID, adjacent, "login-challenge")

    assert first.success is True
    assert second.success is False, (
        "a different still-valid code from the setup window must not log in"
    )
    assert mixin.create_session.call_count == 1


def test_login_then_disable_with_adjacent_code_is_refused(monkeypatch):
    """A window consumed by login cannot authorize a 2FA disable."""
    secret = pyotp.random_base32()
    db = _WindowDB(secret)
    mixin = _otp_mixin(monkeypatch, db)
    setup_mixin = _setup_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        current, adjacent = _adjacent_codes(secret)
        login = mixin.verify_otp(ADMIN_ID, current, "login-challenge")
        ok, message = setup_mixin.disable_otp(ADMIN_ID, "pw", adjacent)

    assert login.success is True
    assert ok is False, "a code from the login window must not disable OTP"
    assert "already used" in message
    assert db.row["totp_enabled"] == 1


@pytest.mark.parametrize(
    ("age_ms", "accepted"),
    [
        (om.ADMIN_TOTP_WINDOW_MS, True),  # exactly at the floor: window elapsed
        (om.ADMIN_TOTP_WINDOW_MS + 1, True),  # older: next window
        (om.ADMIN_TOTP_WINDOW_MS - 1, False),  # younger: same window
    ],
)
def test_window_floor_is_a_rolling_boundary(monkeypatch, age_ms, accepted):
    secret = pyotp.random_base32()
    db = _WindowDB(secret)
    now_ms = 1_800_000_000_000
    monkeypatch.setattr(om.time, "time", lambda: now_ms / 1000.0)
    db.row["otp_last_used_code"] = "used-code"
    db.row["otp_last_used_at"] = now_ms - age_ms
    mixin = _otp_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        code = pyotp.TOTP(secret).now()
        result = mixin.verify_otp(ADMIN_ID, code, "challenge")

    assert result.success is accepted


def test_concurrent_adjacent_codes_mint_one_session(monkeypatch):
    """Two racers from one window: exactly one claim, one session."""
    secret = pyotp.random_base32()
    db = _WindowDB(secret)
    db.claim_barrier = threading.Barrier(2)
    mixin = _otp_mixin(monkeypatch, db)
    results = []
    results_lock = threading.Lock()

    with frozen_totp_time(FROZEN_INSTANT):
        current, adjacent = _adjacent_codes(secret)
        codes = [current, adjacent]

        def attempt(index):
            outcome = mixin.verify_otp(ADMIN_ID, codes[index], f"challenge-{index}")
            with results_lock:
                results.append(outcome)

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)

    assert not any(thread.is_alive() for thread in threads), "worker deadlocked"
    assert len(results) == 2
    assert sum(1 for result in results if result.success) == 1, (
        "only one code from an accepted window may mint a session"
    )
    assert mixin.create_session.call_count == 1


def test_concurrent_setup_verifications_enable_once(monkeypatch):
    """Two racers enabling OTP: the window claim admits one transition."""
    secret = pyotp.random_base32()
    db = _WindowDB(secret, totp_enabled=0)
    db.claim_barrier = threading.Barrier(2)
    mixin = _otp_mixin(monkeypatch, db)
    results = []
    results_lock = threading.Lock()

    with frozen_totp_time(FROZEN_INSTANT):
        current, adjacent = _adjacent_codes(secret)
        codes = [current, adjacent]

        def attempt(index):
            outcome = mixin.verify_otp_setup(
                ADMIN_ID, codes[index], f"setup-challenge-{index}"
            )
            with results_lock:
                results.append(outcome)

        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)

    assert not any(thread.is_alive() for thread in threads), "worker deadlocked"
    assert sum(1 for result in results if result.success) == 1
    assert db.row["totp_enabled"] == 1
    assert db.row["backup_codes_hash"] is not None
    assert mixin.create_session.call_count == 1


def test_concurrent_backup_code_redemption_mints_one_session(monkeypatch):
    """A single-use admin recovery code redeems once under concurrency."""
    secret = pyotp.random_base32()
    code = "A1B2-C3D4"
    db = _WindowDB(secret)
    db.row["backup_codes_hash"] = json.dumps(hash_backup_codes([code]))
    db.backup_barrier = threading.Barrier(2)
    mixin = _otp_mixin(monkeypatch, db)
    results = []
    results_lock = threading.Lock()

    def attempt(index):
        outcome = mixin.verify_otp(ADMIN_ID, code, f"challenge-{index}")
        with results_lock:
            results.append(outcome)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)

    assert not any(thread.is_alive() for thread in threads), "worker deadlocked"
    assert sum(1 for result in results if result.success) == 1
    assert mixin.create_session.call_count == 1
    assert db.session_deletes == 1, (
        "the losing redemption is an authenticated replay and must revoke"
    )


def test_begin_otp_setup_clears_the_consumed_window(monkeypatch):
    """A new secret is a new credential epoch: the old window claim is reset."""
    secret = pyotp.random_base32()
    db = _WindowDB(secret)
    db.row["otp_last_used_code"] = "123456"
    db.row["otp_last_used_at"] = 1_800_000_000_000
    mixin = _setup_mixin(monkeypatch, db)
    monkeypatch.setattr(
        "src.utils.encryption.encrypt_data",
        lambda value, context=None: "cipher-new",
    )
    monkeypatch.setattr(osm, "_create_otp_challenge", lambda *a, **k: "challenge-new")

    result = mixin.begin_otp_setup(ADMIN_ID, "pw")

    assert result.success is True
    assert db.row["otp_last_used_code"] is None
    assert db.row["otp_last_used_at"] is None
    assert db.row["totp_secret_encrypted"] == "cipher-new"


@pytest.mark.parametrize("rowcount", [None, -1, 0, True, False])
def test_enable_with_unknown_rowcount_is_not_success(monkeypatch, rowcount):
    """rowcount None/-1/bool must never be read as "the transition landed"."""
    secret = pyotp.random_base32()
    db = _WindowDB(secret, totp_enabled=0)
    db.enable_rowcount = rowcount
    mixin = _otp_mixin(monkeypatch, db)

    with frozen_totp_time(FROZEN_INSTANT):
        result = mixin.verify_otp_setup(ADMIN_ID, pyotp.TOTP(secret).now(), "challenge")

    assert result.success is False
    assert db.row["totp_enabled"] == 0
    mixin.create_session.assert_not_called()


@pytest.mark.parametrize(
    ("rowcount", "expected"),
    [
        (None, False),
        (-1, False),
        (0, False),
        (True, False),
        (False, False),
        (1, True),
        (2, True),
    ],
)
def test_conditional_update_consumed_requires_a_real_rowcount(rowcount, expected):
    cursor = SimpleNamespace(rowcount=rowcount)
    assert om._conditional_update_consumed(cursor) is expected
