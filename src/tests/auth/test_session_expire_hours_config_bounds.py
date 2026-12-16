"""Manager-side session TTL must stay bounded for absurd config values.

The session-cookie fallback was bounded to 1..8760h (fail-closed 720h)
and explicit expiries gated at year 2100, but the manager that mints the
``expires_at`` the cookie mirrors still re-read ``expire_hours`` /
``trusted_expire_hours`` with a bare ``int(...)``:

- ``float("inf")`` raised ``OverflowError`` on login (``_create_session``)
  and on the verify-time extension paths instead of failing closed;
- a huge finite TTL became an unbounded ``expires_at`` -- the row (and
  any bearer-mode credential) stayed alive effectively forever while
  the cookie gate advertised 1s, and a merely-large trusted TTL
  (e.g. 20000h, still before year 2100) produced an unbounded cookie;
- zero/negative/bool values minted an already-dead session instead of
  the default the junk-type path uses;
- the verify-extension branches used the raw ``expire_hours`` config
  value unconverted, so even a string ``"720"`` raised ``TypeError``
  in the multiply.

Resolution now mirrors the cookie bounds through
``resolve_session_expire_hours``: legitimate values pass through, a
malformed trusted override disables the override, and malformed
``expire_hours`` fails closed to 720h.
"""

import pytest

from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.session_lifetime import resolve_session_expire_hours

pytestmark = pytest.mark.auth

_BAD_HOURS = [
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


@pytest.mark.parametrize("bad_hours", _BAD_HOURS)
def test_bad_expire_hours_fails_closed_to_default(bad_hours):
    assert resolve_session_expire_hours({"expire_hours": bad_hours}) == 720


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(24, 24), (168, 168), (720, 720), (8760, 8760), ("24", 24), (24.0, 24)],
)
def test_legitimate_expire_hours_preserved(raw, expected):
    assert resolve_session_expire_hours({"expire_hours": raw}) == expected


def test_missing_expire_hours_uses_default():
    assert resolve_session_expire_hours({}) == 720


@pytest.mark.parametrize("bad_config", [None, "sessions", 12345, ["expire_hours"]])
def test_non_dict_sessions_config_defaults(bad_config):
    assert resolve_session_expire_hours(bad_config) == 720
    assert resolve_session_expire_hours(bad_config, trusted=True) == 720


@pytest.mark.parametrize("bad_trusted", _BAD_HOURS)
def test_bad_trusted_hours_disable_override(bad_trusted):
    config = {"expire_hours": 24, "trusted_expire_hours": bad_trusted}
    assert resolve_session_expire_hours(config, trusted=True) == 24


def test_legitimate_trusted_hours_preserved():
    config = {"expire_hours": 24, "trusted_expire_hours": 720}
    assert resolve_session_expire_hours(config, trusted=True) == 720
    assert resolve_session_expire_hours(config, trusted=False) == 24


def _manager(trusted):
    manager = object.__new__(LifecycleMixin)
    manager._device_is_trusted_by_id = lambda user_id, device_id: trusted
    return manager


@pytest.mark.parametrize(
    "bad_hours", [float("inf"), float("-inf"), float("nan"), 10**18, 0, -5, True]
)
def test_session_expire_hours_method_fails_closed(bad_hours):
    manager = _manager(trusted=False)
    assert manager._session_expire_hours(1, 2, {"expire_hours": bad_hours}) == 720


def test_session_expire_hours_method_trusted_bounds():
    manager = _manager(trusted=True)
    config = {"expire_hours": 24, "trusted_expire_hours": float("inf")}
    assert manager._session_expire_hours(1, 2, config) == 24
    config = {"expire_hours": 24, "trusted_expire_hours": 8760}
    assert manager._session_expire_hours(1, 2, config) == 8760
    config = {"expire_hours": 24, "trusted_expire_hours": None}
    assert manager._session_expire_hours(1, 2, config) == 24


def test_session_expire_hours_method_non_dict_config():
    manager = _manager(trusted=True)
    assert manager._session_expire_hours(1, 2, None) == 720
