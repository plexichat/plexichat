"""Verify-time session config re-reads must stay bounded.

After ``expire_hours``/``trusted_expire_hours`` were resolved through the
shared fail-closed bound, the verify-time extension paths still re-read
the BASE ``extend_threshold_hours`` raw in both session verifiers, and
``absolute_session_expired`` still used a bare ``int()``:

- a string/junk threshold crashed verification in the ``* 3600 * 1000``
  multiply (``"junk" * 3600`` allocates a huge string, then the
  ``int <= str`` comparison raises ``TypeError``);
- ``float("inf")``/huge thresholds made every verification re-arm the
  session, and a negative threshold silently disabled extension;
- ``float("inf")`` as ``absolute_timeout_hours`` raised ``OverflowError``
  (missed by the ``(TypeError, ValueError)`` catch) on every verify,
  bool ``True`` silently became a 1h absolute cap, and a huge finite
  value effectively uncapped the ceiling.

Resolution now goes through the shared bound: legitimate values
(including the ``0`` always-extend sentinel) pass through, malformed
thresholds fail closed to the historical 24h default, and malformed
absolute-timeout values leave the cap disabled as documented.
"""

import time
from unittest.mock import patch

import pytest
import utils.config as config

from src.core.auth.session_lifetime import (
    absolute_session_expired,
    bounded_extend_threshold_hours,
)
from src.core.database import invalidate_pattern

pytestmark = pytest.mark.auth

_HOUR_MS = 3600 * 1000

_BAD_THRESHOLDS = [
    None,
    True,
    False,
    "junk",
    ["24"],
    {"hours": 24},
    float("inf"),
    float("-inf"),
    float("nan"),
    -1,
    -720,
    8761,
    10**9,
    10**18,
    10**30,
    1e308,
]


@pytest.mark.parametrize("bad", _BAD_THRESHOLDS)
def test_bad_extend_threshold_fails_closed_to_default(bad):
    assert bounded_extend_threshold_hours(bad) == 24


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(0, 0), (1, 1), (24, 24), (8760, 8760), ("24", 24), (24.0, 24)],
)
def test_legitimate_extend_threshold_preserved(raw, expected):
    assert bounded_extend_threshold_hours(raw) == expected


@pytest.mark.parametrize(
    "bad_cap",
    [
        None,
        True,
        False,
        "junk",
        ["720"],
        float("inf"),
        float("-inf"),
        float("nan"),
        0,
        -1,
        8761,
        10**9,
        10**30,
        1e308,
    ],
)
def test_absolute_cap_malformed_or_out_of_range_disables_without_raising(bad_cap):
    now = 1_700_000_000_000
    # Even a session far past any plausible cap is not denied (cap
    # disabled, per the documented missing/unparseable semantics) --
    # and crucially nothing raises OverflowError on inf.
    assert absolute_session_expired(now - 10 * 8760 * _HOUR_MS, bad_cap, now) is False


def test_absolute_cap_legitimate_boundary_preserved():
    now = 1_700_000_000_000
    created = now - 720 * _HOUR_MS
    assert absolute_session_expired(created, 720, now) is True
    assert absolute_session_expired(created + 1, 720, now) is False
    assert absolute_session_expired(created, "720", now) is True


def _make_auth(db, **sessions_overrides):
    old = config.get("authentication", {})
    new = dict(old)
    new["sessions"] = dict(old.get("sessions", {}))
    new["sessions"].update(sessions_overrides)
    config.set("authentication", new)
    from src.core.auth.manager import AuthManager

    return AuthManager(db), old


def _login(auth, name):
    from src.utils import encryption

    with patch.object(encryption, "verify_password", return_value=True):
        auth.register(
            username=name, email=f"{name}@example.com", password="TestPass123!"
        )
        return auth.login(name, "TestPass123!")


def _near_expiry(db, session_id, remaining_hours=12):
    now = int(time.time() * 1000)
    db.execute(
        "UPDATE auth_sessions SET expires_at = ?, last_activity = ? WHERE id = ?",
        (now + remaining_hours * _HOUR_MS, now - 120_000, session_id),
    )
    return now


def _assert_rearmed(db, session_id, expected_hours=24):
    row = db.fetch_one(
        "SELECT expires_at FROM auth_sessions WHERE id = ?", (session_id,)
    )
    expected = int(time.time() * 1000) + expected_hours * _HOUR_MS
    assert abs(row["expires_at"] - expected) < 60_000


def test_verify_with_junk_extend_threshold_rearms_at_bounded_default(db):
    auth, old = _make_auth(
        db,
        expire_hours=24,
        extend_on_activity=True,
        extend_threshold_hours="junk",
        absolute_timeout_hours=720,
    )
    try:
        login = _login(auth, "ext_thresh_junk")
        _near_expiry(db, login.session.id)
        invalidate_pattern("token_verify:*")
        assert auth.verify_token(login.token).valid is True
        _assert_rearmed(db, login.session.id)
    finally:
        config.set("authentication", old)


def test_verify_with_nonfinite_threshold_and_absolute_cap(db):
    auth, old = _make_auth(
        db,
        expire_hours=24,
        extend_on_activity=True,
        extend_threshold_hours=float("inf"),
        absolute_timeout_hours=float("inf"),
    )
    try:
        login = _login(auth, "ext_thresh_inf")
        _near_expiry(db, login.session.id)
        invalidate_pattern("token_verify:*")
        assert auth.verify_token(login.token).valid is True
        _assert_rearmed(db, login.session.id)
    finally:
        config.set("authentication", old)
