"""OAuth state manager must fail closed to safe defaults on malformed config.

``OAuthStateManager`` reads ``max_states_per_ip``, ``state_ttl_seconds``,
``state_token_bytes`` and ``nonce_token_bytes`` from deployment config
(the raw ``oauth`` section is threaded in by ``auth.setup``), and
``verify_state`` reads ``cleanup_on_verify`` through the same config.
The numeric readers were inconsistent:

- ``__init__`` kept any truthy non-dict config, so ``_get_config`` raised
  ``AttributeError`` on every create/verify;
- ``_check_ip_rate_limit`` compared the raw ``max_states_per_ip`` value
  (``max_states <= 0``), raising ``TypeError`` for ``None``/str/list even
  though ``create_state`` sanitised its own copy;
- the TTL resolution called ``int(ttl_config)`` unguarded, raising
  ``ValueError``/``TypeError``/``OverflowError`` on junk, and used a
  caller-supplied ``ttl_seconds`` verbatim (``"600" * 1000`` then
  ``now + str`` raised ``TypeError``);
- ``_bounded_token_bytes`` caught ``TypeError``/``ValueError`` but not
  the ``OverflowError`` that ``int(float("inf"))`` raises.

A typo'd config section must resolve to the shipped defaults -- exactly
as ``_bounded_token_bytes`` already does for the token byte counts --
never turn every OAuth login/state verification into an unhandled 500.
"""

import pytest

from src.core.auth.oauth.state import OAuthStateManager

pytestmark = pytest.mark.auth

PROVIDER = "google"
REDIRECT = "https://example.com/callback"

_MALFORMED_COUNTS = [
    None,
    "10",
    "junk",
    ["10"],
    {"cap": 10},
    True,
    float("inf"),
    float("-inf"),
    float("nan"),
]

_MALFORMED_TTLS = [
    "junk",
    ["600"],
    {"ttl": 600},
    True,
    float("inf"),
    float("nan"),
]


def _assert_round_trip(manager):
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None and state.state_token
    ok, record, err = manager.verify_state(state.state_token, PROVIDER, REDIRECT)
    assert ok is True
    assert err is None
    assert record is not None
    return state


@pytest.mark.parametrize("bad_config", ["oauth", 12345, ["state_ttl_seconds"], {"x"}])
def test_non_dict_manager_config_falls_back_to_defaults(db, bad_config):
    manager = OAuthStateManager(db, bad_config)
    _assert_round_trip(manager)


@pytest.mark.parametrize("bad_cap", _MALFORMED_COUNTS)
def test_malformed_max_states_per_ip_does_not_crash_create(db, bad_cap):
    manager = OAuthStateManager(db, {"max_states_per_ip": bad_cap})
    _assert_round_trip(manager)


@pytest.mark.parametrize("bad_ttl", _MALFORMED_TTLS)
def test_malformed_state_ttl_seconds_falls_back_to_default(db, bad_ttl):
    manager = OAuthStateManager(db, {"state_ttl_seconds": bad_ttl})
    state = _assert_round_trip(manager)
    # Malformed TTL resolves to the shipped 600s default, not a crash
    # and not a caller-chosen unbounded expiry.
    assert state.expires_at - state.created_at == 600_000


@pytest.mark.parametrize("bad_ttl", _MALFORMED_TTLS + ["60", 60.0])
def test_malformed_ttl_seconds_argument_does_not_crash(db, bad_ttl):
    manager = OAuthStateManager(db)
    state = manager.create_state(
        provider=PROVIDER, redirect_uri=REDIRECT, ttl_seconds=bad_ttl
    )
    assert state is not None and state.state_token


def test_non_finite_token_byte_counts_fall_back_to_defaults(db):
    manager = OAuthStateManager(
        db,
        {
            "state_token_bytes": float("inf"),
            "nonce_token_bytes": float("-inf"),
        },
    )
    state = _assert_round_trip(manager)
    assert state.state_token


def test_legitimate_custom_ttl_is_preserved(db):
    """Control: a well-formed custom TTL is still honoured."""
    manager = OAuthStateManager(db, {"state_ttl_seconds": 60})
    state = manager.create_state(provider=PROVIDER, redirect_uri=REDIRECT)
    assert state is not None
    assert state.expires_at - state.created_at == 60_000
