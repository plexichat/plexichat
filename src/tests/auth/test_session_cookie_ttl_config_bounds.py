"""Session-cookie Max-Age must stay bounded for absurd config/expiry values.

``session_cookie_max_age`` re-reads ``authentication.sessions.expire_hours``
when no explicit session expiry is known, with a bare ``int(...)`` guarded
only against ``TypeError``/``ValueError`` -- the same shape the OAuth
state-cookie fix (745f38d) removed from the login-init route:

- ``float("inf")`` raises ``OverflowError`` there, escaping unhandled
  instead of failing closed to the configured default lifetime;
- a huge finite TTL (``10**18``, ``1e308``) becomes an unbounded,
  effectively permanent cookie ``Max-Age``;
- zero/negative/bool values silently resolve to a 1-hour cookie
  (``max(1, int(...))``) instead of the default the junk-type path uses.

The explicit ``expires_at_ms`` path already catches ``OverflowError`` and
fails closed to 1s for malformed values, but a huge finite expiry
(``10**30``) still produced an unbounded Max-Age. It is now gated at the
year-2100 ceiling the token parsers already use (``MAX_EXPIRY_MS`` in
``core.auth.tokens``): a session expiry past that is malformed auth
context, not a lifetime to advertise.
"""

from unittest.mock import patch

import pytest

from src.api.routes.auth import cookies as cookie_mod

pytestmark = pytest.mark.auth

_DEFAULT_MAX_AGE = 720 * 3600

_BAD_EXPIRE_HOURS = [
    None,
    True,
    False,
    "junk",
    ["24"],
    {"hours": 24},
    float("inf"),
    float("-inf"),
    float("nan"),
    0,
    -1,
    -720,
    8761,
    10**9,
    10**18,
    10**30,
    1e308,
]


@pytest.mark.parametrize("bad_hours", _BAD_EXPIRE_HOURS)
def test_bad_expire_hours_fails_closed_to_default(bad_hours):
    with patch.object(
        cookie_mod, "_sessions_config", return_value={"expire_hours": bad_hours}
    ):
        assert cookie_mod.session_cookie_max_age() == _DEFAULT_MAX_AGE


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (24, 24 * 3600),
        (168, 168 * 3600),
        (720, 720 * 3600),
        (8760, 8760 * 3600),
        ("24", 24 * 3600),
        (24.0, 24 * 3600),
    ],
)
def test_legitimate_expire_hours_preserved(raw, expected):
    with patch.object(
        cookie_mod, "_sessions_config", return_value={"expire_hours": raw}
    ):
        assert cookie_mod.session_cookie_max_age() == expected


def test_missing_expire_hours_uses_default():
    with patch.object(cookie_mod, "_sessions_config", return_value={}):
        assert cookie_mod.session_cookie_max_age() == _DEFAULT_MAX_AGE


@pytest.mark.parametrize("bad_expiry", [float("inf"), float("-inf"), float("nan")])
def test_non_finite_explicit_expiry_fails_closed(bad_expiry):
    assert cookie_mod.session_cookie_max_age(bad_expiry) == 1


@pytest.mark.parametrize("absurd_expiry", [10**30, 1e308, 4_102_444_800_001])
def test_absurd_explicit_expiry_fails_closed(absurd_expiry):
    """Past the year-2100 ceiling: malformed context, near-immediate expiry."""
    assert cookie_mod.session_cookie_max_age(absurd_expiry) == 1


def test_explicit_expiry_at_ceiling_is_bounded():
    import time

    now_ms = int(time.time() * 1000)
    result = cookie_mod.session_cookie_max_age(now_ms + 3600_000)
    assert result == pytest.approx(3600, abs=2)
